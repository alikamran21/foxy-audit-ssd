"""L74 · `foxy inspect --libraries`: known holes in the libraries this Python runs, asked of pypi.org by Foxy itself.

foxy-extras plans/features-2027/f6-security-holes.md, section 7 with Amendment 8 (B1 to B10):
  * off unless --libraries is given for the run, and no setting turns it on (D2); off, the terminal and the report
    say how many names and versions it would send, and to whom (B6);
  * what is read: the environment `foxy inspect` runs in, from the running Python's library folders that are on its
    path, files only (B2); an editable, folder, link or version-control install is never sent, nor one whose
    metadata cannot be read, nor a name or version not in the standard form; a `+local` version part never leaves;
  * what is sent: `GET <base>/<canonical name>/<public version>/json`, one request per library, and nothing else; the
    record a local fake service keeps equals the report's `sent` (B3, B8);
  * of each answer only `vulnerabilities[]`'s `id`, `aliases`, `fixed_in` and `withdrawn` are read: a canary in
    `details`, `summary`, `link` and `info` never reaches the report, the terminal or a log (B3);
  * the child: `-I -S`, a fresh temp folder, the standard library only on its path, an audit hook that refuses every
    program start and every socket but to the job's host and port, no proxy, no `.netrc`, no redirect (B4, B5);
  * one request failing stops the check, in fixed words, and what was sent before it stays listed (B6);
  * LIB-001 and LIB-002, with ids and fixed versions kept only in their shapes (B7).

No test here reaches the internet: every run points the child at a local fake through the job (the module's BASE,
set per test), and the real base is pinned to https://pypi.org/pypi.
"""
from __future__ import annotations

import ast
import http.server
import json
import logging
import os
import pathlib
import re
import socket
import socketserver
import subprocess
import sys
import threading
import time

import pytest

from foxy_audit import cli
from foxy_audit.inspector import catalogue, security

try:
    from foxy_audit.inspector import libraries
except ImportError:            # at 76aec1fb the module does not exist: each test below says what the base lacks
    libraries = None

REPO = pathlib.Path(__file__).resolve().parents[2]


# ── a local stand-in for pypi.org's JSON API ─────────────────────────────────────────────────────────────────────

class _Pypi:
    """pypi.org's `/pypi/<name>/<version>/json`, on 127.0.0.1 over plain HTTP. It records every request (method,
    path, headers) and answers from ``self.answers``: path -> (status, headers, body, seconds to wait first,
    seconds between chunks). Any other path is a 200 with no vulnerability."""

    def __init__(self) -> None:
        self.requests: list = []
        self.answers: dict = {}
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                outer.requests.append(("GET", self.path, dict(self.headers)))
                status, headers, body, wait, drip = outer.answers.get(
                    self.path, (200, {}, json.dumps({"info": {"name": "x"}, "vulnerabilities": []}).encode(), 0, 0))
                time.sleep(wait)
                try:
                    self.send_response(status)
                    for k, v in headers.items():
                        self.send_header(k, v)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    if drip:
                        for i in range(len(body)):
                            self.wfile.write(body[i:i + 1])
                            self.wfile.flush()
                            time.sleep(drip)
                    else:
                        self.wfile.write(body)
                except OSError:
                    pass

            do_POST = do_PUT = do_HEAD = do_GET

            def do_CONNECT(self):
                outer.requests.append(("CONNECT", self.path, dict(self.headers)))
                self.send_response(403)
                self.end_headers()

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}/pypi"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def holes(self, name: str, version: str, vulns: list, **extra) -> None:
        body = {"info": {"name": name, "version": version}, "vulnerabilities": vulns, **extra}
        self.answers[f"/pypi/{name}/{version}/json"] = (200, {"Content-Type": "application/json"},
                                                         json.dumps(body).encode(), 0, 0)

    def asked(self) -> list:
        """(name, version) of each GET, in order."""
        out = []
        for method, path, _ in self.requests:
            m = re.fullmatch(r"/pypi/([^/]+)/([^/]+)/json", path)
            out.append((m.group(1), m.group(2)) if m and method == "GET" else (method, path))
        return out

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def pypi(monkeypatch):
    fake = _Pypi()
    if libraries is not None:
        monkeypatch.setattr(libraries, "BASE", fake.base)
    yield fake
    fake.close()


@pytest.fixture(autouse=True)
def _machine(tmp_path, monkeypatch):
    """No FOXY_* setting and no proxy from the developer's shell; the report in the test's own folder."""
    for name in list(os.environ):
        if (name.startswith("FOXY_") and name != "FOXY_SPOOL_PATH") or name.lower() in (
                "http_proxy", "https_proxy", "all_proxy", "no_proxy", "netrc"):
            monkeypatch.delenv(name)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("FOXY_INSPECT_REPORT", str(tmp_path / "report"))


@pytest.fixture
def site(tmp_path, monkeypatch):
    """The environment the check reads: one library folder, on this process's path, holding only what a test puts
    there. The real one's libraries are never read, so no test depends on what this machine has installed."""
    folder = tmp_path / "site-packages"
    folder.mkdir()
    monkeypatch.syspath_prepend(str(folder))
    monkeypatch.setattr(security, "library_folders", lambda: [str(folder)])
    return folder


def _dist(folder: pathlib.Path, name: str, version: str, direct_url=None, metadata: str | None = None,
          dist_name: str | None = None) -> pathlib.Path:
    """An installed distribution as pip leaves it: `<name>-<version>.dist-info` with METADATA, and a
    direct_url.json when given (a dict is written as JSON, a str as it is)."""
    info = folder / f"{dist_name or name.replace('-', '_')}-{version}.dist-info"
    info.mkdir(parents=True)
    (info / "METADATA").write_text(
        metadata if metadata is not None else f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n",
        encoding="utf-8")
    if direct_url is not None:
        (info / "direct_url.json").write_text(direct_url if isinstance(direct_url, str) else json.dumps(direct_url),
                                              encoding="utf-8")
    return info


def _project(tmp_path, files: dict | None = None, name: str = "project") -> pathlib.Path:
    root = tmp_path / name
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in (files or {"app.py": "x = 1\n"}).items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root


def _inspect(capsys, *args) -> tuple:
    try:
        code = cli.main(["inspect", *map(str, args)])
    except SystemExit as exc:      # at the base, argparse refuses a flag it does not know
        code = exc.code
    out, err = capsys.readouterr()
    return code, out, err


def _report() -> dict:
    return json.loads((pathlib.Path(os.environ["FOXY_INSPECT_REPORT"]) / "report.json").read_text(encoding="utf-8"))


def _html() -> str:
    return (pathlib.Path(os.environ["FOXY_INSPECT_REPORT"]) / "report.html").read_text(encoding="utf-8")


def _check(tmp_path, capsys, *flags) -> tuple:
    """`foxy inspect <project> --no-security <flags>`: exit 0, then (the library_check block, the terminal)."""
    code, out, err = _inspect(capsys, _project(tmp_path), "--no-security", *flags)
    assert code == 0, err
    report = _report()
    assert "library_check" in report, "the report has no library_check block"
    return report["library_check"], out


def _line(out: str) -> str:
    lines = [x.strip() for x in out.splitlines() if x.strip().startswith("libraries:")]
    assert len(lines) == 1, f"one libraries: line, got {lines}\n{out}"
    return lines[0]


def _lib(report: dict) -> dict:
    return {f["id"]: f["where"] for f in report["findings"] if f["id"].startswith("LIB-")}


def _ghsa(n: int) -> str:
    """A GHSA id in its shape, n from 0: GHSA-xxxx-xxxx-xxxx with letters from its alphabet."""
    alphabet = "23456789cfghjmpqrvwx"
    return "GHSA-" + "-".join(alphabet[(n + i) % 20] * 4 for i in range(3))


# ── 1 · the switch (B6, D2) ─────────────────────────────────────────────────────────────────────────────────────

def test_off_by_default_it_sends_nothing_and_says_how_many_it_would_send(tmp_path, capsys, site, pypi):
    """D2 · off unless --libraries: nothing reaches the service, and the line counts what switching it on sends."""
    for name in ("alpha", "beta", "gamma"):
        _dist(site, name, "1.0")
    block, out = _check(tmp_path, capsys)
    assert pypi.requests == [], "the check sent something with --libraries off"
    assert (block["state"], block["sent"], block["service"]) == ("off", [], "pypi.org")
    assert _line(out) == ("libraries: not checked (--libraries sends the names and versions of 3 installed "
                          "libraries to pypi.org)")


def test_no_setting_turns_it_on(tmp_path, capsys, monkeypatch, site, pypi):
    """D2 · no lasting setting: a FOXY_* variable named like one changes nothing."""
    _dist(site, "alpha", "1.0")
    for name in ("FOXY_INSPECT_LIBRARIES", "FOXY_LIBRARIES"):
        monkeypatch.setenv(name, "on")
    block, _ = _check(tmp_path, capsys)
    assert block["state"] == "off" and pypi.requests == []


def test_it_asks_once_per_library_and_the_record_equals_what_the_report_says_was_sent(tmp_path, capsys, site, pypi):
    """B3, B8 · one GET per library, the canonical name and the version, and the fake's record is the report's
    `sent`, in order."""
    for name, version in (("alpha", "1.0"), ("Beta_Lib", "2.3.1"), ("gamma.core", "0.9rc1")):
        _dist(site, name, version)
    block, out = _check(tmp_path, capsys, "--libraries")
    assert block["state"] == "ran", block
    sent = [(s["name"], s["version"]) for s in block["sent"]]
    assert sorted(sent) == sorted([("alpha", "1.0"), ("beta-lib", "2.3.1"), ("gamma-core", "0.9rc1")])
    assert pypi.asked() == sent, "what reached the service is not what the report lists"
    assert all(s["local_kept_back"] is False for s in block["sent"])
    assert _line(out) == "libraries: pypi.org was asked about 3 installed libraries: no known hole, 0 not sent"


def test_the_terminal_counts_the_holes_the_libraries_and_what_was_not_sent(tmp_path, capsys, site, pypi):
    """B6 · `H known holes in L of them, U not sent`."""
    _dist(site, "alpha", "1.0")
    _dist(site, "beta", "2.0")
    _dist(site, "gamma", "3.0")
    _dist(site, "mine", "0.1", direct_url={"url": "file:///src/mine", "dir_info": {"editable": True}})
    pypi.holes("alpha", "1.0", [{"id": "PYSEC-2026-1", "aliases": ["CVE-2026-10001"], "fixed_in": ["1.1"]},
                                {"id": _ghsa(1), "aliases": [], "fixed_in": []}])
    pypi.holes("beta", "2.0", [{"id": "PYSEC-2026-2", "aliases": [], "fixed_in": ["2.1"]}])
    _, out = _check(tmp_path, capsys, "--libraries")
    assert _line(out) == ("libraries: pypi.org was asked about 3 installed libraries: 3 known holes in 2 of them, "
                          "1 not sent")


# ── 2 · what is read, and what is never sent (B2) ───────────────────────────────────────────────────────────────

@pytest.mark.parametrize("direct_url, reason", [
    ({"url": "file:///src/acme-internal", "dir_info": {"editable": True}}, "installed as editable"),
    ({"url": "file:///src/acme-internal", "dir_info": {}}, "installed from a folder, a link or version control"),
    ({"url": "https://git.example.invalid/acme.git", "vcs_info": {"vcs": "git", "commit_id": "0" * 40}},
     "installed from a folder, a link or version control"),
    ({"url": "https://files.example.invalid/acme-1.0.tar.gz", "archive_info": {}},
     "installed from a folder, a link or version control"),
    ({"url": "file:///wheels/acme-1.0-py3-none-any.whl", "archive_info": {}},
     "installed from a folder, a link or version control"),
])
def test_an_editable_a_folder_a_link_and_a_version_control_install_are_never_sent(tmp_path, capsys, site, pypi,
                                                                                  direct_url, reason):
    """B2 · its direct_url.json says it did not come from an index: listed as not sent, with the reason."""
    _dist(site, "acme-internal", "1.0", direct_url=direct_url)
    _dist(site, "public-lib", "1.0")
    block, _ = _check(tmp_path, capsys, "--libraries")
    assert pypi.asked() == [("public-lib", "1.0")]
    assert block["not_sent"] == [{"name": "acme-internal", "reason": reason}]


@pytest.mark.parametrize("direct_url", ["{not json", "[1, 2]"])
def test_metadata_that_cannot_be_read_is_not_sent(tmp_path, capsys, site, pypi, direct_url):
    _dist(site, "acme-odd", "1.0", direct_url=direct_url)
    block, _ = _check(tmp_path, capsys, "--libraries")
    assert pypi.requests == []
    assert block["not_sent"] == [{"name": "acme-odd", "reason": "its metadata could not be read"}]


@pytest.mark.parametrize("name, version", [("acme lib", "1.0"), ("acme-", "1.0"), ("acme", "1.0.0.RC1"),
                                           ("acme", "v1.0"), ("acme", "1.0-1"), ("acme", "01.0")])
def test_a_name_or_version_not_in_the_standard_form_is_not_sent(tmp_path, capsys, site, pypi, name, version):
    """B2 · PEP 508's name and PEP 440's canonical public version, or nothing goes."""
    _dist(site, name, version, dist_name="acme_odd")
    block, _ = _check(tmp_path, capsys, "--libraries")
    assert pypi.requests == []
    assert [x["reason"] for x in block["not_sent"]] == ["its name or version is not in the standard form"]


def test_a_local_version_part_never_leaves_the_machine(tmp_path, capsys, site, pypi):
    """B2 · `2.1.0+cu118` sends `2.1.0`; the report says a part was kept back."""
    _dist(site, "torchish", "2.1.0+cu118")
    block, _ = _check(tmp_path, capsys, "--libraries")
    assert pypi.asked() == [("torchish", "2.1.0")]
    assert not any("cu118" in path for _, path, _ in pypi.requests)
    assert block["sent"] == [{"name": "torchish", "version": "2.1.0", "local_kept_back": True}]


def test_a_name_met_twice_counts_once_the_first_found(tmp_path, capsys, monkeypatch, site, pypi):
    """B2 · as an import would: the folder earlier on the path wins."""
    later = tmp_path / "later-site"
    later.mkdir()
    sys.path.insert(sys.path.index(str(site)) + 1, str(later))
    monkeypatch.setattr(security, "library_folders", lambda: [str(later), str(site)])
    _dist(site, "Twice_Lib", "1.0")
    _dist(later, "twice-lib", "9.9")
    try:
        block, _ = _check(tmp_path, capsys, "--libraries")
    finally:
        sys.path.remove(str(later))
    assert pypi.asked() == [("twice-lib", "1.0")]
    assert len(block["sent"]) == 1


def test_only_the_environment_it_runs_in_is_read(tmp_path, capsys, monkeypatch, site, pypi):
    """L74 build, measured: the running Python's library folders include its user site and its base install's
    site-packages, which a virtual environment does not run (208 names where the venv held 118). Only a library
    folder that is on this process's path is read."""
    elsewhere = tmp_path / "user-site"
    elsewhere.mkdir()
    monkeypatch.setattr(security, "library_folders", lambda: [str(site), str(elsewhere)])
    _dist(site, "in-this-env", "1.0")
    _dist(elsewhere, "not-in-this-env", "1.0")
    _check(tmp_path, capsys, "--libraries")
    assert pypi.asked() == [("in-this-env", "1.0")]


def test_a_distribution_in_the_project_is_never_read_as_an_installed_library(tmp_path, capsys, monkeypatch, site,
                                                                              pypi):
    """The project's own folder on the path (PYTHONPATH, an old `setup.py develop`) holds an egg-info: it is not a
    library folder, so its name is never sent."""
    root = _project(tmp_path)
    info = root / "acme_private.egg-info"
    info.mkdir()
    (info / "PKG-INFO").write_text("Metadata-Version: 2.1\nName: acme-private\nVersion: 4.2.0\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(root))
    _dist(site, "public-lib", "1.0")
    code, _, err = _inspect(capsys, root, "--no-security", "--libraries")
    assert code == 0, err
    assert pypi.asked() == [("public-lib", "1.0")]


# ── 3 · the service and what is read of its answer (B3, B7) ─────────────────────────────────────────────────────

def test_the_real_base_is_pypi_org():
    assert libraries is not None, "foxy_audit.inspector.libraries does not exist"
    assert (libraries.BASE, libraries.SERVICE) == ("https://pypi.org/pypi", "pypi.org")


def test_a_canary_in_the_answers_text_never_reaches_the_report_the_terminal_or_a_log(tmp_path, capfd, caplog, site,
                                                                                     pypi):
    """B3 · only id, aliases, fixed_in and withdrawn are read: the package's own text (`info`), an advisory's
    `details`, `summary` and `link`, and any other field never reach the JSON, the page, either stream or a log."""
    mark = "c4n4ry" + "74L"
    caplog.set_level(logging.DEBUG)
    _dist(site, "alpha", "1.0")
    pypi.holes("alpha", "1.0", [{"id": "PYSEC-2026-1", "aliases": ["CVE-2026-10001"], "fixed_in": ["1.1"],
                                 "details": f"{mark} details", "summary": f"{mark} summary",
                                 "link": f"https://{mark}.example.invalid", "source": mark, mark: mark}],
               info={"description": f"{mark} readme", "summary": mark, "home_page": mark}, urls=[{"url": mark}])
    status, headers, body, wait, drip = pypi.answers["/pypi/alpha/1.0/json"]
    pypi.answers["/pypi/alpha/1.0/json"] = (status, {**headers, "X-Note": mark}, body, wait, drip)
    code, out, err = _inspect(capfd, _project(tmp_path), "--no-security", "--libraries")
    raw = (tmp_path / "report" / "report.json").read_text(encoding="utf-8")
    html = _html()
    jcode, jout, jerr = _inspect(capfd, _project(tmp_path), "--no-security", "--libraries", "--json")
    logs = "\n".join(r.getMessage() for r in caplog.records)
    assert code == 0 and jcode == 0, err + jerr
    assert _lib(json.loads(raw)), "the hole was not read, so this test proves nothing"
    for where, text in (("stdout", out), ("stderr", err), ("json", raw), ("html", html), ("--json stdout", jout),
                        ("--json stderr", jerr), ("logs", logs)):
        assert mark not in text, f"the marker reached the {where}"


def test_the_child_hands_back_only_ids_aliases_and_fixed_versions(tmp_path, pypi):
    """B3, B4 · the child's own stdout, before the parent reads it again: indexes and the three fields only. The
    parent's shape check drops any other text that reached it, so only this test sees the child's filter itself."""
    assert libraries is not None, "foxy_audit.inspector.libraries does not exist"
    mark = "c4n4ry" + "74F"
    pypi.holes("alpha", "1.0", [{"id": "PYSEC-2026-1", "aliases": ["CVE-2026-10001"], "fixed_in": ["1.1"],
                                 "details": mark, "summary": mark, "link": mark, "source": mark}],
               info={"description": mark})
    job = {"path": libraries.standard_library(str(tmp_path)), "host": "127.0.0.1", "port": pypi.port,
           "base": pypi.base, "libraries": [["alpha", "1.0"]], "seconds": 10, "max_bytes": libraries.MAX_BYTES,
           "refused": list(libraries.REFUSED), "user_agent": libraries.USER_AGENT}
    text, timed_out, code = libraries.run_child(job, 60)
    assert (timed_out, code) == (False, 0), text
    assert mark not in text
    lines = [json.loads(line) for line in text.splitlines()]
    assert lines == [{"asking": 0}, {"answer": 0, "found": True,
                                     "holes": [["PYSEC-2026-1", ["CVE-2026-10001"], ["1.1"]]]}, {"done": True}]


def test_a_withdrawn_advisory_is_skipped(tmp_path, capsys, site, pypi):
    _dist(site, "alpha", "1.0")
    pypi.holes("alpha", "1.0", [{"id": "PYSEC-2026-1", "aliases": [], "fixed_in": ["1.1"],
                                 "withdrawn": "2026-10-01T00:00:00Z"}])
    block, out = _check(tmp_path, capsys, "--libraries")
    assert not _lib(_report()) and block["results"]["holes"] == 0
    assert "no known hole" in _line(out)


def test_a_library_pypi_does_not_know_is_listed_as_sent_and_not_on_pypi(tmp_path, capsys, site, pypi):
    """B3 · a 404 is `not on pypi.org`: the name was sent, and the report says so."""
    _dist(site, "acme-private-core", "4.2.0")
    _dist(site, "alpha", "1.0")
    pypi.answers["/pypi/acme-private-core/4.2.0/json"] = (404, {}, b'{"message": "Not Found"}', 0, 0)
    block, _ = _check(tmp_path, capsys, "--libraries")
    assert block["state"] == "ran"
    assert ("acme-private-core", "4.2.0") in [(s["name"], s["version"]) for s in block["sent"]]
    assert block["results"]["not_on_pypi"] == ["acme-private-core"]


def test_entries_that_name_each_other_are_one_hole(tmp_path, capsys, site, pypi):
    """Measured on pypi.org (L74 build): most holes are listed twice, a GHSA and a PYSEC entry naming each other
    (140 entries, 85 holes). They are one place, with every id once."""
    _dist(site, "alpha", "1.0")
    ghsa = _ghsa(2)
    pypi.holes("alpha", "1.0", [{"id": ghsa, "aliases": ["CVE-2026-10001"], "fixed_in": ["1.1"]},
                                {"id": "PYSEC-2026-7", "aliases": ["CVE-2026-10001", ghsa], "fixed_in": ["1.1"]}])
    block, _ = _check(tmp_path, capsys, "--libraries")
    [place] = _lib(_report())["LIB-001"]
    assert sorted(place["ids"]) == sorted([ghsa, "CVE-2026-10001", "PYSEC-2026-7"])
    assert block["results"]["holes"] == 1


def test_ids_and_fixed_versions_out_of_shape_are_dropped_and_counted(tmp_path, capsys, site, pypi):
    """B7 · PYSEC, GHSA and CVE in their shapes; a fixed version in B2's shape; anything else is dropped, counted."""
    _dist(site, "alpha", "1.0")
    pypi.holes("alpha", "1.0", [{"id": "PYSEC-2026-1", "aliases": ["BIT-alpha-2026-1", "CVE-26-1", "<b>x</b>", 7],
                                 "fixed_in": ["1.1", "1.1-final", "<i>", None]}])
    block, _ = _check(tmp_path, capsys, "--libraries")
    [place] = _lib(_report())["LIB-001"]
    assert (list(place["ids"]), list(place["fixed_in"])) == (["PYSEC-2026-1"], ["1.1"])
    assert block["results"]["dropped"] == 7


def test_an_answer_larger_than_the_cap_is_not_read(tmp_path, capsys, monkeypatch, site, pypi):
    """B3 · read up to a size cap (4 MiB; 1000 bytes here): a larger answer stops the check in fixed words."""
    if libraries is not None:
        monkeypatch.setattr(libraries, "MAX_BYTES", 1000)
    _dist(site, "alpha", "1.0")
    pypi.holes("alpha", "1.0", [], padding="x" * 2000)
    block, out = _check(tmp_path, capsys, "--libraries")
    assert (block["state"], block["why"]) == ("did_not_run", "pypi.org answered in a way this foxy-audit does not read")
    assert _line(out) == ("libraries: did not run: pypi.org answered in a way this foxy-audit does not read "
                          "(1 name and version was sent first)")      # R23 (Amendment 9): the singular


# ── 4 · the child, the network and the proxy rule (B4, B5) ─────────────────────────────────────────────────────

def test_a_redirect_is_never_followed(tmp_path, capsys, site, pypi):
    """B4 · a 301 to another host: not followed, the check stops, the other host hears nothing."""
    other = _Pypi()
    try:
        _dist(site, "alpha", "1.0")
        pypi.answers["/pypi/alpha/1.0/json"] = (301, {"Location": f"{other.base}/alpha/1.0/json"}, b"", 0, 0)
        block, _ = _check(tmp_path, capsys, "--libraries")
    finally:
        other.close()
    assert other.requests == [], "the redirect was followed"
    assert (block["state"], block["why"]) == ("did_not_run", "pypi.org answered in a way this foxy-audit does not read")


@pytest.mark.parametrize("variable", ["HTTPS_PROXY", "https_proxy", "ALL_PROXY"])
def test_a_proxy_stops_the_check_and_nothing_is_sent(tmp_path, capsys, monkeypatch, site, pypi, variable):
    """B5 · any https or all proxy: the check does not run and sends nothing, to the service or to the proxy."""
    proxy = _Pypi()
    try:
        monkeypatch.setenv(variable, f"http://127.0.0.1:{proxy.port}")
        _dist(site, "alpha", "1.0")
        block, out = _check(tmp_path, capsys, "--libraries")
    finally:
        proxy.close()
    assert pypi.requests == [] and proxy.requests == []
    why = "this machine is set to use a proxy, and the library check connects only directly; nothing was sent"
    assert (block["state"], block["why"], block["sent"]) == ("did_not_run", why, [])
    assert _line(out) == f"libraries: did not run: {why}"


def test_a_netrc_login_is_never_sent(tmp_path, capsys, monkeypatch, site, pypi):
    """Step 0 measured pip-audit's session sending a `.netrc` login; Foxy's request carries none."""
    netrc = tmp_path / "netrc"
    netrc.write_text("default login someone password c4n4ry74N\n", encoding="utf-8")
    monkeypatch.setenv("NETRC", str(netrc))
    (tmp_path / "home" / ".netrc").write_text(netrc.read_text(encoding="utf-8"), encoding="utf-8")
    (tmp_path / "home" / "_netrc").write_text(netrc.read_text(encoding="utf-8"), encoding="utf-8")
    _dist(site, "alpha", "1.0")
    _check(tmp_path, capsys, "--libraries")
    assert pypi.requests, "nothing was asked, so this test proves nothing"
    assert all("authorization" not in {k.lower() for k in headers} for _, _, headers in pypi.requests)


def test_a_service_that_cannot_be_reached_sends_nothing_and_says_so(tmp_path, capsys, monkeypatch, site):
    """B6 · the fixed words; K is 0, so no count is added."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()                          # nothing listens there now
    if libraries is not None:
        monkeypatch.setattr(libraries, "BASE", f"http://127.0.0.1:{port}/pypi")
    _dist(site, "alpha", "1.0")
    block, out = _check(tmp_path, capsys, "--libraries")
    assert (block["state"], block["why"], block["sent"]) == ("did_not_run", "pypi.org could not be reached", [])
    assert _line(out) == "libraries: did not run: pypi.org could not be reached"


def test_a_slow_answer_stops_the_check_and_what_was_sent_stays_listed(tmp_path, capsys, monkeypatch, site, pypi):
    """B6 · one request failing stops the check, with no partial answer; the names sent before it stay listed."""
    if libraries is not None:
        monkeypatch.setattr(libraries, "REQUEST_SECONDS", 1)
    for name in ("alpha", "beta", "gamma"):
        _dist(site, name, "1.0")
    pypi.holes("alpha", "1.0", [{"id": "PYSEC-2026-1", "aliases": [], "fixed_in": ["1.1"]}])
    pypi.answers["/pypi/beta/1.0/json"] = (200, {}, b'{"vulnerabilities": []}', 5, 0)
    block, out = _check(tmp_path, capsys, "--libraries")
    assert (block["state"], block["why"]) == ("did_not_run", "pypi.org did not answer in time")
    assert [s["name"] for s in block["sent"]] == ["alpha", "beta"] == [n for n, _ in pypi.asked()]
    assert not _lib(_report()), "no partial answer: alpha's hole is not reported"
    assert _line(out) == "libraries: did not run: pypi.org did not answer in time (2 names and versions were sent first)"


def test_the_whole_check_has_a_time_limit(tmp_path, capsys, monkeypatch, site, pypi):
    """B6 · an answer that trickles in, each piece inside the per-request limit, still ends at the whole-check limit
    (600 s; 3 s here)."""
    if libraries is not None:
        monkeypatch.setattr(libraries, "TIMEOUT_SECONDS", 3)
    _dist(site, "alpha", "1.0")
    pypi.answers["/pypi/alpha/1.0/json"] = (200, {}, b'{"vulnerabilities": []}' + b" " * 200, 0, 0.1)
    started = time.monotonic()
    block, _ = _check(tmp_path, capsys, "--libraries")
    assert time.monotonic() - started < 15
    assert (block["state"], block["why"]) == ("did_not_run", "pypi.org did not answer in time")
    assert [s["name"] for s in block["sent"]] == ["alpha"]


def test_the_child_runs_isolated_in_a_fresh_folder_on_the_standard_library_alone(tmp_path, monkeypatch, site, pypi,
                                                                                  capsys):
    """B4 · `-I -S -c`, a new empty working folder removed afterwards, and a path with no site-packages and no
    folder of the project or the working folder."""
    assert libraries is not None, "foxy_audit.inspector.libraries does not exist"
    seen = []
    real = libraries.subprocess.run

    def spy(cmd, *a, **k):
        seen.append((cmd[:4], k.get("cwd"), sorted(os.listdir(k["cwd"])), json.loads(k["input"])))
        return real(cmd, *a, **k)
    monkeypatch.setattr(libraries.subprocess, "run", spy)
    root = _project(tmp_path)
    monkeypatch.syspath_prepend(str(root))
    monkeypatch.chdir(root)
    _dist(site, "alpha", "1.0")
    code, _, err = _inspect(capsys, root, "--no-security", "--libraries")
    assert code == 0, err
    [(cmd, cwd, listed, job)] = seen
    assert cmd == [sys.executable, "-I", "-S", "-c"] and listed == [] and not os.path.exists(cwd)
    for entry in job["path"]:
        low = entry.lower()
        assert "site-packages" not in low and "dist-packages" not in low, entry
        assert not os.path.realpath(entry).lower().startswith(os.path.realpath(str(root)).lower()), entry
    assert (job["host"], job["port"]) == ("127.0.0.1", pypi.port)


def test_a_planted_module_in_the_project_never_runs_in_the_child(tmp_path, capsys, monkeypatch, site, pypi):
    """B4 · MAIN's L73 probes, adapted: modules named like the ones the child imports (socket, ssl, http, email),
    planted in the scanned folder, the working folder and a folder that holds the root, all on the path ahead of
    the standard library: none runs, and the check runs."""
    marks = tmp_path / "marks"
    marks.mkdir()

    def planted(name: str) -> str:
        return (f"import pathlib\npathlib.Path({str(marks)!r}, {name!r}).write_text('ran')\n"
                f"raise ImportError('planted {name} ran')\n")
    holder = tmp_path / "holder"
    root = _project(tmp_path, {"app.py": "x = 1\n"}, "holder/socket")
    work = _project(tmp_path, {"app.py": "x = 1\n"}, "work")
    for folder, tag in ((root, "root"), (work, "work")):
        for mod in ("socket", "ssl", "selectors", "email"):
            (folder / f"{mod}.py").write_text(planted(f"{tag}-{mod}"), encoding="utf-8")
        (folder / "http").mkdir()
        (folder / "http" / "__init__.py").write_text(planted(f"{tag}-http"), encoding="utf-8")
    (root / "__init__.py").write_text(planted("root-as-package"), encoding="utf-8")
    monkeypatch.chdir(work)
    for folder in (holder, root, work):
        monkeypatch.syspath_prepend(str(folder))
    _dist(site, "alpha", "1.0")
    code, _, err = _inspect(capsys, root, "--no-security", "--libraries")
    assert code == 0, err
    assert _report()["library_check"]["state"] == "ran", _report()["library_check"]
    assert sorted(p.name for p in marks.iterdir()) == []


def test_the_child_s_hook_allows_only_the_job_s_host_port_and_resolved_addresses():
    """B4 · the audit hook, run as the child runs it: every program start refused; `socket.getaddrinfo` only for the
    job's host and port, resolved by the hook itself and recorded; `socket.connect` only to a recorded address and
    that port; every other socket call refused."""
    assert libraries is not None, "foxy_audit.inspector.libraries does not exist"
    space: dict = {}
    exec(compile(libraries.GUARD, "GUARD", "exec"), space)
    guard, allowed = space["make_guard"]("127.0.0.1", 8443, list(libraries.REFUSED))
    for event in ("subprocess.Popen", "os.system", "os.posix_spawn", "os.startfile"):
        with pytest.raises(PermissionError):
            guard(event, ())
    for args in (("127.0.0.2", 8443, 0, 1, 0, 0), ("127.0.0.1", 443, 0, 1, 0, 0), ("localhost", 8443, 0, 1, 0, 0)):
        with pytest.raises(PermissionError):
            guard("socket.getaddrinfo", args)
    assert allowed == set()
    guard("socket.getaddrinfo", ("127.0.0.1", 8443, 0, 1, 0, 0))
    assert allowed == {"127.0.0.1"}
    guard("socket.__new__", (None, 2, 1, 0))
    with pytest.raises(PermissionError):
        guard("socket.connect", (None, ("10.0.0.1", 8443)))
    with pytest.raises(PermissionError):
        guard("socket.connect", (None, ("127.0.0.1", 8444)))
    guard("socket.connect", (None, ("127.0.0.1", 8443)))
    for event, args in (("socket.bind", (None, ("127.0.0.1", 0))), ("socket.sendto", (None, b"", ("1.1.1.1", 53))),
                        ("socket.gethostbyname", ("example.com",))):
        with pytest.raises(PermissionError):
            guard(event, args)


def test_the_child_builds_its_opener_with_no_proxy_no_redirect_and_the_system_store():
    """B4 · the calls the child makes, named: a test cannot reach pypi.org's certificate, so its source is held."""
    assert libraries is not None, "foxy_audit.inspector.libraries does not exist"
    child = libraries.CHILD
    for call in ("urllib.request.ProxyHandler({})", "TlsHandler(context=ssl.create_default_context())",
                 "class TlsHandler(urllib.request.HTTPSHandler)", "return self.do_open(Https, req, context=self.tls)",
                 "def redirect_request(self, req, fp, code, msg, headers, newurl):\n        return None",
                 "sys.addaudithook(guard)"):
        assert call in child, call
    assert child.index("sys.addaudithook(guard)") < child.index("import urllib"), "the hook is in place first"


def test_the_child_is_python_39_source_with_no_f_string():
    assert libraries is not None, "foxy_audit.inspector.libraries does not exist"
    tree = ast.parse(libraries.CHILD, feature_version=(3, 9))
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.JoinedStr)], "no f-string: 3.9 to 3.11 differ"


def test_the_module_imports_only_the_standard_library_and_no_network_code_at_its_top():
    """B1 · `urllib` and `ssl` live only in the child's source."""
    path = REPO / "sdk" / "src" / "foxy_audit" / "inspector" / "libraries.py"
    assert path.exists(), "sdk/src/foxy_audit/inspector/libraries.py does not exist"
    tree = ast.parse(path.read_text(encoding="utf-8"))
    top = set()
    for node in tree.body:
        if isinstance(node, ast.Import):
            top |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            top.add(node.module.split(".")[0])
    assert top <= {"__future__", "json", "os", "re", "shutil", "subprocess", "sys", "tempfile"}, top


# ── 5 · the findings, the report and the page (B7, B8) ─────────────────────────────────────────────────────────

def test_the_catalogue_has_lib_001_and_lib_002_in_the_owners_words():
    lib = {f.id: f for f in catalogue.CATALOGUE if f.id.startswith("LIB-")}
    assert lib["LIB-001"].title == "A library you run has a known hole, and a newer version fixes it"
    assert lib["LIB-002"].title == "A library you run has a known hole that no released version fixes yet"
    for f in lib.values():
        assert f.severity == "high"
        assert {r.id for r in f.rows} == {"GDPR-005", "SOC2-007", "SOC2-004", "HIPAA-011"}


def test_a_hole_with_a_fix_is_lib_001_and_one_without_is_lib_002_each_place_with_its_link(tmp_path, capsys, site,
                                                                                          pypi):
    _dist(site, "alpha", "1.0")
    _dist(site, "beta", "2.0")
    pypi.holes("alpha", "1.0", [{"id": "PYSEC-2026-1", "aliases": ["CVE-2026-10001"], "fixed_in": ["1.2", "1.1"]}])
    pypi.holes("beta", "2.0", [{"id": "CVE-2026-10002", "aliases": [], "fixed_in": []}])
    _check(tmp_path, capsys, "--libraries")
    report = _report()
    found = _lib(report)
    assert found["LIB-001"] == [{"library": "alpha", "version": "1.0", "ids": ["PYSEC-2026-1", "CVE-2026-10001"],
                                 "fixed_in": ["1.1", "1.2"],
                                 "link": "https://osv.dev/vulnerability/PYSEC-2026-1"}]
    assert found["LIB-002"] == [{"library": "beta", "version": "2.0", "ids": ["CVE-2026-10002"], "fixed_in": [],
                                 "link": "https://osv.dev/vulnerability/CVE-2026-10002"}]
    assert {f["id"]: f["severity"] for f in report["findings"] if f["id"].startswith("LIB-")} == {
        "LIB-001": "high", "LIB-002": "high"}


def test_fail_on_counts_the_lib_findings(tmp_path, capsys, site, pypi):
    _dist(site, "alpha", "1.0")
    pypi.holes("alpha", "1.0", [{"id": "PYSEC-2026-1", "aliases": [], "fixed_in": ["1.1"]}])
    root = _project(tmp_path)
    assert _inspect(capsys, root, "--no-security", "--libraries", "--fail-on", "high")[0] == 1
    assert _inspect(capsys, root, "--no-security", "--fail-on", "high")[0] == 0


def test_the_library_check_block_and_the_report_stays_v1(tmp_path, capsys, site, pypi):
    """B8 · additive to foxy-inspect-v1."""
    _dist(site, "alpha", "1.0")
    _dist(site, "mine", "0.1", direct_url={"url": "file:///x", "dir_info": {"editable": True}})
    block, _ = _check(tmp_path, capsys, "--libraries")
    assert _report()["schema"] == "foxy-inspect-v1"
    assert set(block) == {"state", "why", "service", "address", "sent", "not_sent", "results"}
    assert set(block["results"]) == {"would_send", "asked", "holes", "libraries_with_holes", "not_on_pypi", "dropped"}
    assert (block["address"], block["results"]["would_send"], block["results"]["asked"]) == (pypi.base, 1, 1)


def test_the_page_has_a_section_for_the_libraries_with_what_was_sent_and_what_was_not(tmp_path, capsys, site, pypi):
    """B8 · "Known holes in your libraries": what was sent, what was not, and the holes."""
    _dist(site, "alpha", "1.0")
    _dist(site, "torchish", "2.1.0+cu118")
    _dist(site, "mine", "0.1", direct_url={"url": "file:///x", "dir_info": {"editable": True}})
    pypi.holes("alpha", "1.0", [{"id": "PYSEC-2026-1", "aliases": [], "fixed_in": ["1.1"]}])
    _check(tmp_path, capsys, "--libraries")
    html = _html()
    assert ">Known holes in your libraries<" in html
    section = html.split('id="h-libraries"', 1)[1].split("</section>", 1)[0]
    for text in ("alpha", "torchish", "2.1.0", "mine", "installed as editable", 'id="lib-001"',
                 "https://osv.dev/vulnerability/PYSEC-2026-1"):
        assert text in section, text
    assert "cu118" not in html
    findings = html.split('id="h-findings"', 1)[1].split("</section>", 1)[0]
    assert "lib-001" not in findings


def test_the_page_s_empty_sentence_counts_what_was_asked(tmp_path, capsys, site, pypi):
    for name in ("alpha", "beta"):
        _dist(site, name, "1.0")
    _check(tmp_path, capsys, "--libraries")
    section = _html().split('id="h-libraries"', 1)[1].split("</section>", 1)[0]
    assert "pypi.org knows of no hole in the 2 installed libraries it was asked about." in section


@pytest.mark.parametrize("flags, said", [
    ((), "It used no network"),
    (("--libraries",), "sent the name and version of 1 installed library to pypi.org"),     # R23: the singular
])
def test_the_page_says_what_left_this_machine(tmp_path, capsys, site, pypi, flags, said):
    """B9 · the report's "What this report is not": the library check is the one exception, and only when asked."""
    _dist(site, "alpha", "1.0")
    _check(tmp_path, capsys, *flags)
    part = _html().split('id="h-not"', 1)[1].split("</section>", 1)[0]
    assert said in part


# ── 6 · --last, and the manual's samples (B10: #746, #749) ─────────────────────────────────────────────────────

def test_last_prints_both_blocks_as_the_run_did(tmp_path, capsys, site, pypi):
    _dist(site, "alpha", "1.0")
    _, out = _check(tmp_path, capsys, "--libraries")
    code, again, err = _inspect(capsys, "--last")
    assert code == 0, err
    assert _line(again) == _line(out)


#: #746 · what --last prints for a stored block it does not read: fixed words, never the stored text.
NOT_READ_CODE = "security: not shown (the last report's code check is not in a form this foxy-audit reads)"
NOT_READ_LIBRARIES = "libraries: not shown (the last report's library check is not in a form this foxy-audit reads)"
MARK = "c4n4ry" + "746 X"


def _planted(code_check: dict | None, library_check: dict | None) -> None:
    """A report.json a project could ship in its own `.foxy-inspect`: schema foxy-inspect-v1, any text inside."""
    folder = pathlib.Path(os.environ["FOXY_INSPECT_REPORT"])
    folder.mkdir(parents=True, exist_ok=True)
    report = {"schema": "foxy-inspect-v1", "root": "proj", "summary": {"findings": 0, "high": 0, "medium": 0, "low": 0},
              "findings": [], "audited_functions": [], "while_it_ran": [],
              "coverage": {"files_scanned": 1, "not_parsed": [], "skipped": [], "ai_calls": 0, "unaudited": 0,
                           "limit": ""}}
    for key, block in (("code_check", code_check), ("library_check", library_check)):
        if block is not None:
            report[key] = block
    (folder / "report.json").write_text(json.dumps(report), encoding="utf-8")


_RAN_CODE = {"state": "ran", "why": "", "checker": "Bandit", "version": "1.9.4", "range": ">=1.8.6,<2",
             "install": 'pip install "foxy-audit[security]"', "files_checked": 1, "results": 0, "not_read": [],
             "left_out": {"assert_in_tests": 0, "low_confidence": 0}, "silenced": {"results": 0, "files": []},
             "all": False}
_RAN_LIBRARIES = {"state": "ran", "why": "", "service": "pypi.org", "address": "https://pypi.org/pypi", "sent": [],
                  "not_sent": [], "results": {"would_send": 0, "asked": 0, "holes": 0, "libraries_with_holes": 0,
                                              "not_on_pypi": [], "dropped": 0}}


@pytest.mark.parametrize("code_check", [
    {**_RAN_CODE, "state": "did_not_run", "why": MARK},
    {**_RAN_CODE, "version": "1.9.4 " + MARK},
    {**_RAN_CODE, "state": "needs_the_add_on", "install": MARK},
    {**_RAN_CODE, "state": "off", "why": MARK},
    {"state": "exploded"},
    {"state": "ran", "version": "1.9.4"},
    {**_RAN_CODE, "files_checked": MARK},
])
def test_last_never_prints_a_stored_code_check_it_does_not_read(tmp_path, capsys, code_check):
    """#746 · a planted report: its code check reaches the terminal only as this version's own words; a state or a
    key this version does not write is one neutral line, never a traceback."""
    _planted(code_check, _RAN_LIBRARIES)
    code, out, err = _inspect(capsys, "--last")
    assert code == 0 and "Traceback" not in out + err, err
    assert MARK not in out + err
    assert f"  {NOT_READ_CODE}" in out.splitlines(), out


@pytest.mark.parametrize("library_check", [
    {**_RAN_LIBRARIES, "state": "did_not_run", "why": MARK},
    {**_RAN_LIBRARIES, "state": "exploded"},
    {"state": "ran"},
    {**_RAN_LIBRARIES, "results": {**_RAN_LIBRARIES["results"], "asked": MARK}},
    {**_RAN_LIBRARIES, "service": MARK},
])
def test_last_never_prints_a_stored_library_check_it_does_not_read(tmp_path, capsys, library_check):
    """#746 · the same rule for the library check's block."""
    _planted(_RAN_CODE, library_check)
    code, out, err = _inspect(capsys, "--last")
    assert code == 0 and "Traceback" not in out + err, err
    assert MARK not in out + err
    assert f"  {NOT_READ_LIBRARIES}" in out.splitlines(), out


def test_the_manuals_real_run_samples_print_every_line_a_run_prints():
    """#749 · a sample the manual says a real run printed carries the `security:` and `libraries:` lines every run
    prints since L73 and L74, and (L75, f7-answer-safety.md 4.2 E) the `answers:` line after them."""
    text = (REPO / "docs" / "sdk" / "inspector.md").read_text(encoding="utf-8")
    samples = [b for b in re.findall(r"```text\n(.*?)```", text, re.S) if b.startswith("Foxy Audit · inspect")]
    assert samples, "no sample of foxy inspect's output"
    for sample in samples:
        assert re.search(r"^  security: ", sample, re.M), f"a sample with no security: line:\n{sample}"
        assert re.search(r"^  libraries: .*\n  answers: ", sample, re.M), f"a sample with no answers: line:\n{sample}"


# ── 7 · rework 1 (f6-security-holes.md, Amendment 9: R18 to R26) ───────────────────────────────────────────────

def test_the_whole_checks_limit_follows_the_number_of_libraries(tmp_path, capsys, monkeypatch, site, pypi):
    """R18 · the larger of 600 s and 5 s for each library asked: 600 for 10 libraries, 2,500 for 500. (600 s alone
    leaves room for about 380 at the measured rate.)"""
    seen = []

    def spy(cmd, *a, **k):
        seen.append(k.get("timeout"))
        return subprocess.CompletedProcess(cmd, 0, b"", b"")
    monkeypatch.setattr(subprocess, "run", spy)
    for n in range(500):
        _dist(site, f"lib{n:03d}", "1.0")
        if n + 1 in (10, 500):
            _check(tmp_path, capsys, "--libraries")
    assert seen == [600, 2500], seen


def test_a_lib_001_place_whose_fixed_versions_are_out_of_shape_says_so(tmp_path, capsys, site, pypi):
    """R19 · pypi.org names a fixed version, none in a shape this version reads: still LIB-001, and its place never
    says that no version fixes it."""
    _dist(site, "alpha", "1.0")
    pypi.holes("alpha", "1.0", [{"id": "PYSEC-2026-1", "aliases": [], "fixed_in": ["1.0.0-1"]}])
    _check(tmp_path, capsys, "--libraries")
    assert list(_lib(_report())) == ["LIB-001"]
    section = _html().split('id="h-libraries"', 1)[1].split("</section>", 1)[0]
    assert "a fixed version is named, in a form this foxy-audit does not read" in section
    assert "no released version fixes it" not in section


def test_equal_places_are_one_hole(tmp_path, capsys, site, pypi):
    """R20 · two entries whose ids are all dropped and whose fixed versions are the same are one place, and the
    counts say one hole: the block, the terminal and the finding agree."""
    _dist(site, "alpha", "1.0")
    pypi.holes("alpha", "1.0", [{"id": "BIT-alpha-2026-1", "aliases": [], "fixed_in": ["1.1"]},
                                {"id": "BIT-alpha-2026-2", "aliases": [], "fixed_in": ["1.1"]}])
    block, out = _check(tmp_path, capsys, "--libraries")
    assert (block["results"]["holes"], block["results"]["libraries_with_holes"]) == (1, 1), block["results"]
    assert len(_lib(_report())["LIB-001"]) == 1
    assert "1 known hole" in _line(out) and "in 1 of them" in _line(out)


def test_a_version_pypi_does_not_have_is_named_with_its_version(tmp_path, capsys, site, pypi):
    """R21 · a 404 says pypi.org does not have that version (a deleted release, an in-house build of a public
    library, a private one): the page names the library and the version."""
    _dist(site, "requests", "2.99.0")
    pypi.answers["/pypi/requests/2.99.0/json"] = (404, {}, b"{}", 0, 0)
    block, _ = _check(tmp_path, capsys, "--libraries")
    assert block["results"]["not_on_pypi"] == ["requests"]
    section = _html().split('id="h-libraries"', 1)[1].split("</section>", 1)[0]
    # The fact's own <dd>: the list of names sent, lower on the page, holds the same text (falsification, N10).
    fact = section.split("<dt>Version not on pypi.org</dt>", 1)[1].split("</dd>", 1)[0]
    assert "<code>requests 2.99.0</code>" in fact, fact


def test_every_request_carries_the_same_headers(tmp_path, capsys, site, pypi):
    """R22 · no Python version, no foxy-audit version: the headers are the same on every machine."""
    _dist(site, "alpha", "1.0")
    _check(tmp_path, capsys, "--libraries")
    [(method, _, headers)] = pypi.requests
    assert method == "GET"
    assert {k.lower(): v for k, v in headers.items()} == {
        "accept-encoding": "identity", "connection": "close", "host": f"127.0.0.1:{pypi.port}",
        "user-agent": "foxy-audit"}


@pytest.mark.parametrize("scenario", ["off", "ran", "stopped", "page"])
def test_a_count_of_one_reads_in_the_singular(tmp_path, capsys, monkeypatch, site, pypi, scenario):
    """R23 · one library, one hole, one name sent: the terminal and the page say so in the singular."""
    _dist(site, "alpha", "1.0")
    if scenario == "off":
        _, out = _check(tmp_path, capsys)
        assert _line(out) == ("libraries: not checked (--libraries sends the name and version of 1 installed library "
                              "to pypi.org)")
    elif scenario == "ran":
        pypi.holes("alpha", "1.0", [{"id": "PYSEC-2026-1", "aliases": [], "fixed_in": ["1.1"]}])
        _, out = _check(tmp_path, capsys, "--libraries")
        assert _line(out) == ("libraries: pypi.org was asked about 1 installed library: 1 known hole in 1 of them, "
                              "0 not sent")
    elif scenario == "stopped":
        pypi.answers["/pypi/alpha/1.0/json"] = (500, {}, b"{}", 0, 0)
        _, out = _check(tmp_path, capsys, "--libraries")
        assert _line(out).endswith(" (1 name and version was sent first)"), _line(out)
    else:
        _check(tmp_path, capsys, "--libraries")
        section = _html().split('id="h-libraries"', 1)[1].split("</section>", 1)[0]
        assert "The 1 name and version sent" in section
        assert "pypi.org knows of no hole in the 1 installed library it was asked about." in section


def test_the_page_never_says_no_network_after_a_lookup(tmp_path, capsys, monkeypatch, site):
    """R24 · with --libraries the child looked pypi.org up, even when nothing was sent; the proxy stop and the check
    off still say "It used no network"."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    port = listener.getsockname()[1]
    listener.close()
    if libraries is not None:
        monkeypatch.setattr(libraries, "BASE", f"http://127.0.0.1:{port}/pypi")
    _dist(site, "alpha", "1.0")
    block, _ = _check(tmp_path, capsys, "--libraries")
    assert (block["state"], block["sent"]) == ("did_not_run", [])
    part = _html().split('id="h-not"', 1)[1].split("</section>", 1)[0]
    text = " ".join(re.sub(r"<[^>]+>", "", part).split())         # the page sets the flag in <code>
    assert ("With --libraries, it looked up pypi.org and sent no library's name or version. Nothing else left this "
            "machine, and nothing in this report was sent anywhere.") in text
    assert "It used no network" not in part
    monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{port}")
    _check(tmp_path, capsys, "--libraries")
    assert "It used no network" in _html().split('id="h-not"', 1)[1].split("</section>", 1)[0]


def test_a_line_before_the_wait_goes_to_stderr(tmp_path, capsys, site, pypi):
    """R25 · the check can take minutes: one line on stderr before the scan, so --json stays JSON."""
    _dist(site, "alpha", "1.0")
    code, out, err = _inspect(capsys, _project(tmp_path), "--no-security", "--libraries", "--json")
    assert code == 0, err
    assert err.splitlines()[:1] == ["libraries: the check asks pypi.org once for each installed library; this can "
                                    "take a few minutes"], err
    assert json.loads(out)["library_check"]["state"] == "ran"
    code, _, err = _inspect(capsys, _project(tmp_path), "--no-security")
    assert code == 0 and "libraries:" not in err


@pytest.mark.parametrize("words", [
    ("One request to pypi.org for each library, `https://pypi.org/pypi/<name>/<version>/json`: the library's name and "
     "its version. The request carries no login and no cookie, and its headers are the same on every machine "
     "(`User-Agent: foxy-audit`, with no version of Python or of foxy-audit). Never your code, your prompts or your "
     "data. A version's local part stays on your machine: for `2.1.0+cu118`, it sends `2.1.0`. The report lists every "
     "name and version it sent."),                                                                   # R22
    ("A library installed from your own folder in a way that leaves no such mark, such as `python setup.py install`, "
     "is sent like any other."),                                                                     # R26
    "pypi.org does not have that version, so its holes were not checked",                            # R21
    "5 seconds for each library",                                                                     # R18
    "The words follow the count",                                                                     # R23
])
def test_the_manual_says_it(words):
    """R18, R21, R22, R23, R26 · the manual's words, as Amendment 9 gives them where it gives them."""
    text = (REPO / "docs" / "sdk" / "inspector.md").read_text(encoding="utf-8")
    assert words in " ".join(text.split()), words


# ── 8 · rework 2 (f6-security-holes.md, Amendment 10: R30, R31, R27's and R28's manual lines) ────────────────────

def test_metadata_with_no_version_could_not_be_read(tmp_path, capsys, site, pypi):
    """R30 · a METADATA with no Version is unreadable metadata, not a version out of the standard form."""
    _dist(site, "acme-nov", "1.0", metadata="Metadata-Version: 2.1\nName: acme-nov\n")
    block, _ = _check(tmp_path, capsys, "--libraries")
    assert pypi.requests == []
    assert block["not_sent"] == [{"name": "acme-nov", "reason": "its metadata could not be read"}]


def test_the_page_lists_what_is_never_sent_when_the_check_did_not_run(tmp_path, capsys, monkeypatch, site, pypi):
    """R31 · asked for and stopped (here by the proxy rule), the section still says what is never sent."""
    monkeypatch.setenv("HTTPS_PROXY", f"http://127.0.0.1:{pypi.port}")
    _dist(site, "alpha", "1.0")
    _dist(site, "acme-app", "0.1", direct_url={"url": "file:///src/acme-app", "dir_info": {"editable": True}})
    block, _ = _check(tmp_path, capsys, "--libraries")
    assert block["state"] == "did_not_run"
    section = _html().split('id="h-libraries"', 1)[1].split("</section>", 1)[0]
    assert "<dt>Never sent</dt>" in section and "<code>acme-app</code> (installed as editable)" in section


@pytest.mark.parametrize("words", [
    ('**"another copy\'s metadata comes first on the path"**: a leftover `bandit-*.dist-info` folder from an earlier '
     "install comes before the real one on Python's path. Remove the leftover folder."),            # R27
    "without its metadata beside it",                                                               # R28
])
def test_the_manuals_troubleshooting_names_the_code_checks_new_reasons(words):
    text = (REPO / "docs" / "sdk" / "inspector.md").read_text(encoding="utf-8")
    assert words in " ".join(text.split()), words


@pytest.mark.parametrize("why", [
    ("Bandit 1.9.4 is installed, but another copy's metadata comes first on the path, and Bandit takes its list of "
     "checks from that copy"),                                                                     # R27
    "Bandit's code is on the path without its metadata beside it, so this foxy-audit cannot tell its version",  # R28
])
def test_last_prints_the_code_checks_new_reasons(tmp_path, capsys, why):
    """R27, R28 · `written_why` knows the two reasons rework 2 writes, so `--last` prints them, not the neutral line."""
    _planted({**_RAN_CODE, "state": "did_not_run", "why": why}, _RAN_LIBRARIES)
    code, out, err = _inspect(capsys, "--last")
    assert code == 0, err
    assert f"  security: did not run: {why}" in out.splitlines(), out


# ── 9 · L77 (f7-answer-safety.md, Amendment 11, H11 (b), #768): name order ────────────────────────────────────────

def test_the_libraries_are_sent_and_listed_in_name_order(tmp_path, capsys, monkeypatch, site, pypi):
    """H11 (b), #768: the libraries are sent, and listed, by their canonical name and then their version, whatever
    order their folders give them (NTFS lists a folder alphabetically, Linux in any order, so which libraries were sent
    when a request failed partway differed by machine). Here three folders on the path in reverse name order, each
    holding one library to send and one never sent (at 002c50e9: in the folders' order, gamma first)."""
    folders = {}
    for name in ("alpha", "beta", "gamma"):
        folders[name] = tmp_path / f"site-{name}"
        folders[name].mkdir()
        _dist(folders[name], name, "1.0")
        _dist(folders[name], f"mine-{name}", "0.1", direct_url={"url": "file:///src", "dir_info": {"editable": True}})
        monkeypatch.syspath_prepend(str(folders[name]))
    monkeypatch.setattr(security, "library_folders", lambda: [str(f) for f in folders.values()])
    block, _ = _check(tmp_path, capsys, "--libraries")
    assert block["state"] == "ran", block
    assert [s["name"] for s in block["sent"]] == ["alpha", "beta", "gamma"] == [n for n, _ in pypi.asked()]
    assert [n["name"] for n in block["not_sent"]] == ["mine-alpha", "mine-beta", "mine-gamma"], block["not_sent"]
