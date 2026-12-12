"""L73 · `foxy inspect`'s code check: holes in the project's own code, found by Bandit (the `security` add-on).

foxy-extras plans/features-2027/f6-security-holes.md, section 4 with Amendments 2 and 3:
  * each SEC- group has a project that raises it and a twin that does not (D-c), and B602 and B605 split by Bandit's
    own severity (D-e);
  * Bandit reads exactly the files the Inspector's scan selects, in a child process that starts in a fresh empty
    folder and imports nothing from the scanned folder or the working folder (D-a): a planted `yaml.py` or `json.py`
    never runs, and neither does anything the check reads;
  * the report holds file, line, function, test id, CWE and confidence, never Bandit's `code`, its `issue_text` or
    the words of a `# nosec` comment (the canary);
  * `assert` in test files and Bandit's least-certain results are left out and counted, `--security-all` takes them
    in (D-b, D3); a silenced line is counted (D3);
  * `--no-security` and FOXY_INSPECT_SECURITY turn the check off (D-d); without the add-on the report says the one
    extra install and nothing else changes; a Bandit outside >=1.8.6,<2, one whose library changed, one that never
    finishes: "did not run", never a crash (D-a, D-f);
  * no socket and no program is started by the check, even by a Bandit that tries.

Bandit is the `security` extra: `pip install -e "./sdk[security]"` (CI's sdk-and-chain installs it). A test that needs
the real one fails, never skips, without it: a guard nothing runs is not a guard.
"""
from __future__ import annotations

import ast
import importlib.util
import json
import logging
import os
import pathlib
import re
import socket
import subprocess
import sys
import sysconfig
import time
import warnings

import pytest

from foxy_audit import cli
from foxy_audit.inspector import catalogue

#: Built at run time, so no line of this file is shaped like a secret (gitleaks, Amendment 3).
PW = "pass" + "word"


def _module():
    from foxy_audit.inspector import security as module
    return module


@pytest.fixture(autouse=True)
def _machine(tmp_path, monkeypatch):
    """No FOXY_* setting from the developer's shell but the conftest's spool; the report in the test's own folder."""
    for name in list(os.environ):
        if name.startswith("FOXY_") and name != "FOXY_SPOOL_PATH":
            monkeypatch.delenv(name)
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("FOXY_INSPECT_REPORT", str(tmp_path / "report"))


@pytest.fixture
def bandit():
    """The real Bandit, from the `security` extra. Missing, the test fails and says how to install it."""
    if importlib.util.find_spec("bandit") is None:
        pytest.fail('Bandit is not installed: pip install -e "./sdk[security]" (the add-on these tests check)')


def _project(tmp_path, files: dict, name: str = "project") -> pathlib.Path:
    root = tmp_path / name
    root.mkdir(parents=True, exist_ok=True)
    for rel, text in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text.lstrip("\n"), encoding="utf-8", newline="\n")
    return root


def _inspect(capsys, *args) -> tuple[int, str, str]:
    code = cli.main(["inspect", *map(str, args)])
    out, err = capsys.readouterr()
    return code, out, err


def _report() -> dict:
    return json.loads((pathlib.Path(os.environ["FOXY_INSPECT_REPORT"]) / "report.json").read_text(encoding="utf-8"))


def _html() -> str:
    return (pathlib.Path(os.environ["FOXY_INSPECT_REPORT"]) / "report.html").read_text(encoding="utf-8")


def _run(tmp_path, capsys, files: dict, *flags) -> dict:
    code, _, err = _inspect(capsys, _project(tmp_path, files), *flags)
    assert code == 0, err
    return _report()


def _sec(report: dict) -> dict:
    """{SEC- id: [its places]}."""
    return {f["id"]: f["where"] for f in report["findings"] if f["id"].startswith("SEC-")}


def _tests_of(places: list) -> set:
    return {w["test_id"] for w in places}


# ── 1 · each group: a hole that raises it, a twin that does not (D-c) ────────────────────────────────────────

#: group -> (the hole, its twin, a Bandit id the hole must raise). Each file is the whole project.
GROUPS = {
    "SEC-001": (f'import os\n{PW} = "hunter2-but-longer"\n',
                f'import os\n{PW} = os.environ["DB_{PW.upper()}"]\n', "B105"),
    "SEC-002": ('import subprocess\ndef grep(term):\n    subprocess.run(f"grep {term} /var/log/app.log", shell=True)\n',
                'import shutil\ndef grep(term):\n    return shutil.which(term)\n', "B602"),
    "SEC-003": ("def answer(reply):\n    return eval(reply)\n",
                "import json\ndef answer(reply):\n    return json.loads(reply)\n", "B307"),
    "SEC-004": ("import pickle\ndef load(blob):\n    return pickle.loads(blob)\n",
                "import json\ndef load(blob):\n    return json.loads(blob)\n", "B301"),
    "SEC-005": ("import torch\ndef model(path):\n    return torch.load(path)\n",
                "import torch\ndef model(path):\n    return torch.load(path, weights_only=True)\n", "B614"),
    "SEC-006": ("def find(cur, uid):\n    cur.execute(\"SELECT name FROM users WHERE id = '%s'\" % uid)\n",
                "def find(cur, uid):\n    cur.execute(\"SELECT name FROM users WHERE id = %s\", (uid,))\n", "B608"),
    "SEC-007": ("import requests\ndef fetch(url):\n    return requests.get(url, verify=False, timeout=5)\n",
                "import requests\ndef fetch(url):\n    return requests.get(url, timeout=5)\n", "B501"),
    "SEC-008": ("import ftplib\ndef go(host):\n    return ftplib.FTP(host)\n",
                "import ssl\ndef go():\n    return ssl.create_default_context()\n", "B321"),
    "SEC-009": ("import hashlib\ndef digest(b):\n    return hashlib.md5(b).hexdigest()\n",
                "import hashlib\ndef digest(b):\n    return hashlib.sha256(b).hexdigest()\n", "B324"),
    "SEC-010": ("import jinja2\nenv = jinja2.Environment(autoescape=False)\n",
                "import jinja2\nenv = jinja2.Environment(autoescape=True)\n", "B701"),
    "SEC-011": ("from flask import Flask\napp = Flask(__name__)\napp.run(debug=True)\n",
                "from flask import Flask\napp = Flask(__name__)\napp.run()\n", "B201"),
    "SEC-012": ("import xml.etree.ElementTree as ET\ndef parse(data):\n    return ET.fromstring(data)\n",
                "import defusedxml.ElementTree as ET\ndef parse(data):\n    return ET.fromstring(data)\n", "B314"),
    "SEC-013": ("import os\ndef save(path):\n    os.chmod(path, 0o777)\n",
                "import os\ndef save(path):\n    os.chmod(path, 0o600)\n", "B103"),
    "SEC-014": ("import pickle\n", "import json\n", "B403"),
    "SEC-015": ('import subprocess\ndef grep(term):\n    subprocess.run(["/usr/bin/grep", term])\n',
                "def grep(term):\n    return term\n", "B603"),
    "SEC-016": ("def tidy(item):\n    try:\n        item.close()\n    except Exception:\n        pass\n",
                "import logging\ndef tidy(item):\n    try:\n        item.close()\n    except OSError:\n"
                "        logging.exception('close')\n", "B110"),
    "SEC-017": ("def delete(user):\n    assert user.is_admin\n    user.delete()\n",
                "def delete(user):\n    if not user.is_admin:\n        raise PermissionError('admin')\n    user.delete()\n",
                "B101"),
    "SEC-018": ('access = "user"\nif access != "none‮⁦":  # check⁩⁦\n    print(access)\n',
                'access = "user"\nif access != "none":  # check\n    print(access)\n', "B613"),
    "SEC-099": ("from wsgiref.handlers import CGIHandler\n", "from wsgiref.simple_server import make_server\n", "B412"),
}


def test_the_groups_are_the_catalogues_sec_findings():
    """D-c · SEC-001 to SEC-018 and the catch-all SEC-099, each with a fixture here."""
    ids = {f.id for f in catalogue.CATALOGUE if f.id.startswith("SEC-")}
    assert ids == set(GROUPS) == {f"SEC-{n:03d}" for n in range(1, 19)} | {"SEC-099"}


@pytest.mark.parametrize("group", sorted(GROUPS))
def test_each_group_is_raised_by_its_hole_and_not_by_its_twin(tmp_path, capsys, bandit, group):
    hole, twin, test_id = GROUPS[group]
    raised = _sec(_run(tmp_path, capsys, {"app/hole.py": hole}))
    assert group in raised and test_id in _tests_of(raised[group]), raised
    assert {w["file"] for w in raised[group]} == {"app/hole.py"}
    clean = _sec(_run(tmp_path / "twin", capsys, {"app/twin.py": twin}))
    assert group not in clean, clean


def test_every_bandit_test_belongs_to_one_group_or_the_catch_all():
    """The 75 tests Bandit 1.8.6 and 1.9.4 hold (Step 0, item 4), each in one group; B602 and B605 in SEC-002."""
    sec = _module()
    owned = [t for f in catalogue.CATALOGUE for t in f.checks]
    assert len(owned) == len(set(owned)), "a Bandit test in two groups"
    assert sec.group_for("B602", "HIGH") == sec.group_for("B605", "HIGH") == "SEC-002"
    assert sec.group_for("B602", "LOW") == sec.group_for("B605", "LOW") == "SEC-015"
    assert sec.group_for("B999", "HIGH") == "SEC-099"
    assert sec.group_for("B101", "LOW") == "SEC-017"


def test_a_fixed_shell_command_is_another_program_and_a_built_one_is_a_shell_command(tmp_path, capsys, bandit):
    """D-e · B602 at Bandit's LOW (a fixed string) is SEC-015; at HIGH (built from a variable) SEC-002."""
    raised = _sec(_run(tmp_path, capsys, {"app/run.py": (
        "import subprocess\n"
        "def fixed():\n    subprocess.call('ls -l', shell=True)\n"
        "def built(cmd):\n    subprocess.call(cmd, shell=True)\n")}))
    assert [(w["line"], w["bandit_severity"]) for w in raised["SEC-002"] if w["test_id"] == "B602"] == [(5, "high")]
    assert [(w["line"], w["bandit_severity"]) for w in raised["SEC-015"] if w["test_id"] == "B602"] == [(3, "low")]


# ── 2 · what each place holds, and what it never holds ───────────────────────────────────────────────────────

def test_a_place_is_file_line_function_test_cwe_confidence_and_bandits_severity(tmp_path, capsys, bandit):
    """D-h · the new `where` fields, on SEC- entries only."""
    # Falsification (M21): with SEC- findings alone the check on the others ran on nothing; COV-001 is raised too.
    report = _run(tmp_path, capsys, {"app/svc.py": (
        "class Box:\n    def open(self, reply):\n        return eval(reply)\n"
        "def top(reply):\n    return eval(reply)\n"
        "eval('1')\n"), "app/ai.py": (
        "from openai import OpenAI\nclient = OpenAI()\n"
        "def ask(p):\n    return client.chat.completions.create(model='m', messages=p)\n")})
    assert "COV-001" in {f["id"] for f in report["findings"]}
    places = sorted(_sec(report)["SEC-003"], key=lambda w: w["line"])
    assert [set(w) for w in places] == [{"file", "line", "function", "test_id", "cwe", "confidence",
                                          "bandit_severity"}] * 3
    assert [(w["line"], w["function"]) for w in places] == [(3, "open"), (5, "top"), (6, None)]
    assert {(w["test_id"], w["cwe"], w["confidence"], w["bandit_severity"]) for w in places} == {
        ("B307", 78, "high", "medium")}
    for f in report["findings"]:
        if not f["id"].startswith("SEC-"):
            assert all(set(w) == {"file", "line"} for w in f["where"]), f


def test_the_canary_never_leaves_except_as_a_file_and_line(tmp_path, capfd, monkeypatch, caplog, bandit):
    """CB · a marker in a secret, a dict's value, string literals, comments, a `# nosec` comment's words, a path
    literal and a docstring: none reaches the report's JSON or HTML, the terminal (both forms) or a log. Bandit
    itself carries it in `code`, in `issue_text` (B105 to B107, B103) and in its log (the `# nosec` words).

    Amendment 5, R13 · the terminal is file descriptors 1 and 2 (`capfd`), so a child process writing there is seen
    too. Measured while building it: an invalid escape in a string makes Python 3.12 and later print a SyntaxWarning
    with the source line, and the scan's own parse in this process printed the marker on stderr."""
    mark = "c4n4ry" + "73Q"
    caplog.set_level(logging.DEBUG)
    files = {"app/leak.py": f'''
"""{mark} docstring"""
import os
import subprocess
# {mark} comment
PATTERN = "\\d {mark} an invalid escape"
{PW} = "{mark}-assigned-value"
SETTINGS = {{"{PW}": "{mark}-in-a-dict"}}

def connect(user, {PW}="{mark}-default"):
    os.chmod("/srv/{mark}/key.pem", 0o777)
    return login(user, {PW}="{mark}-funcarg")

def listing():
    # B107 is reported over its function's whole line range, so a # nosec inside connect() would silence it
    subprocess.call("ls {mark}", shell=True)  # nosec {mark} words
'''}
    root = _project(tmp_path, files)
    assert "\\d" in (root / "app" / "leak.py").read_text(encoding="utf-8")
    code, out, err = _inspect(capfd, root)
    raw = (tmp_path / "report" / "report.json").read_text(encoding="utf-8")
    html = _html()
    jcode, jout, jerr = _inspect(capfd, root, "--json")
    logs = "\n".join(r.getMessage() for r in caplog.records)
    report = json.loads(raw)
    assert code == 0 and jcode == 0
    # A real terminal: pytest records warnings rather than printing them, so the command also runs as a process of
    # its own, with this SDK on its path, from a folder that holds no module, and its two streams are read whole.
    sdk_src = str(pathlib.Path(cli.__file__).resolve().parents[1])
    real = subprocess.run([sys.executable, "-c", "import sys; from foxy_audit import cli; sys.exit(cli.main(sys.argv[1:]))",
                           "inspect", str(root)], cwd=str(tmp_path / "report"), capture_output=True,
                          env={**os.environ, "PYTHONPATH": sdk_src})
    assert real.returncode == 0, real.stderr.decode("utf-8", "replace")
    for where, data in (("a real stdout", real.stdout), ("a real stderr", real.stderr)):
        assert mark.encode() not in data, f"the marker reached {where}: {data.decode('utf-8', 'replace')[-300:]}"
    raised = _sec(report)
    assert {"B105", "B106", "B107"} <= _tests_of(raised["SEC-001"]) and "B103" in _tests_of(raised["SEC-013"])
    assert report["code_check"]["silenced"]["results"] >= 1, "the # nosec line was read and counted"
    for where, text in (("stdout", out), ("stderr", err), ("json", raw), ("html", html), ("--json stdout", jout),
                        ("--json stderr", jerr), ("logs", logs)):
        assert mark not in text, f"the marker reached the {where}"
    assert all(re.fullmatch(r"app/leak\.py", w["file"]) for places in raised.values() for w in places)


def test_the_child_hands_back_only_metadata(tmp_path, bandit):
    """D-a · the child's stdout: the version, then per result file, line, test id, Bandit's severity, confidence and
    CWE; the silenced count per file; the files not read with Bandit's fixed reason. Never a line of code."""
    sec = _module()
    mark = "c4n4ry" + "74Q"
    root = _project(tmp_path, {"a.py": f'{PW} = "{mark}-value"  # nosec {mark}\nx = eval("{mark}")\n',
                               "b.py": "def (:\n"})
    raw = sec.run_child([str(root / "a.py"), str(root / "b.py")], sys.path, timeout=120)
    assert mark not in raw
    out = json.loads(raw)
    assert set(out) == {"version", "results", "silenced", "not_read"}
    assert re.fullmatch(r"1\.\d+\.\d+", out["version"])
    for r in out["results"]:
        f, line, test_id, severity, confidence, cwe = r
        assert (f, type(line), type(cwe)) == (str(root / "a.py"), int, int)
        assert re.fullmatch(r"B\d{3}", test_id) and {severity, confidence} <= {"LOW", "MEDIUM", "HIGH"}
    assert out["silenced"] == {str(root / "a.py"): 1}
    assert out["not_read"] == [[str(root / "b.py"), "syntax error while parsing AST from file"]]


def test_the_child_is_python_39_source():
    """The SDK declares >=3.9 and CI runs 3.13 only: the child's code is a string, which the token guard
    (test_python_39_source.py) never reads, so it is parsed here as 3.9 would."""
    tree = ast.parse(_module().CHILD, feature_version=(3, 9))
    assert not [n for n in ast.walk(tree) if isinstance(n, ast.JoinedStr)], "no f-string: 3.9 to 3.11 differ"


# ── 3 · what it reads, and what it never runs (D-a) ─────────────────────────────────────────────────────────

def test_it_reads_exactly_the_files_the_scan_selects(tmp_path, capsys, bandit):
    """Never the whole folder on Bandit's own rules: a virtual environment, a hidden folder, site-packages and a
    file over 1 MB are skipped by the scan and so never read; Bandit's default excludes match a path's substring
    (`CVS`, `.git`), which would drop these two files silently (Step 0, item 3)."""
    hole = "x = eval('1')\n"
    files = {"app/CVSexport.py": hole, "app/sync.github.py": hole, "app/ok.py": hole,
             ".hidden/h.py": hole, "site-packages/s.py": hole, "env/pyvenv.cfg": "home = x\n", "env/v.py": hole,
             "app/big.py": hole + "#" * 1_000_001 + "\n"}
    report = _run(tmp_path, capsys, files)
    checked = {w["file"] for w in _sec(report)["SEC-003"]}
    assert checked == {"app/CVSexport.py", "app/sync.github.py", "app/ok.py"}
    assert report["code_check"]["files_checked"] == 3


def test_it_never_imports_or_runs_a_planted_module(tmp_path, capsys, monkeypatch, bandit):
    """D-a · `yaml.py` and `json.py` planted in the scanned folder and in the working folder, both on sys.path the
    way `python -m` and a src layout put them: Bandit imports yaml and json, and neither file runs. Nor does a file
    the check reads, which raises on import."""
    marks = tmp_path / "marks"
    marks.mkdir()

    def planted(name: str) -> str:
        return (f"import pathlib\npathlib.Path({str(marks)!r}, {name!r}).write_text('ran')\n"
                f"raise ImportError('planted {name} ran')\n")
    root = _project(tmp_path, {"yaml.py": planted("scanned-yaml"), "json.py": planted("scanned-json"),
                               "app.py": planted("app") + "x = eval('1')\n"})
    work = _project(tmp_path, {"yaml.py": planted("work-yaml"), "json.py": planted("work-json")}, "work")
    monkeypatch.chdir(work)
    for folder in (root, work):
        monkeypatch.syspath_prepend(str(folder))
    monkeypatch.syspath_prepend("")
    code, _, err = _inspect(capsys, root)
    report = _report()
    assert code == 0, err
    assert report["code_check"]["state"] == "ran", report["code_check"]
    assert "SEC-003" in _sec(report)
    assert sorted(p.name for p in marks.iterdir()) == []


def test_the_child_starts_in_a_fresh_empty_folder_and_leaves_none(tmp_path, monkeypatch, bandit):
    """D-a · its working folder is a new empty temp folder (on 3.9 and 3.10 `-I` keeps the script path, which for
    `-c` is that folder), removed afterwards."""
    sec = _module()
    seen = []
    real = subprocess.run

    def spy(cmd, *a, **k):
        cwd = k.get("cwd")
        seen.append((cmd[:4], cwd, sorted(os.listdir(cwd))))
        return real(cmd, *a, **k)
    monkeypatch.setattr(sec.subprocess, "run", spy)
    root = _project(tmp_path, {"a.py": "x = 1\n"})
    sec.run_child([str(root / "a.py")], sys.path, timeout=120)
    [(cmd, cwd, listed)] = seen
    # Amendment 5, R10 · and -S: no `site`, so no .pth file and no editable-install finder runs in the child.
    assert cmd == [sys.executable, "-I", "-S", "-c"] and listed == []
    assert not os.path.exists(cwd), "the child's folder is removed"


def test_the_childs_import_path_drops_the_working_and_scanned_folders(tmp_path, monkeypatch):
    """Amendment 4, R1 · by real path: '' and the working folder go, and so do the scanned root and everything inside
    it, a skipped `.vendor` among them; an entry inside one of the running Python's own folders stays (d), so a
    virtual environment inside the project still serves the add-on. The function takes those folders, so the test
    names them."""
    sec = _module()
    root = _project(tmp_path, {"src/app/a.py": "x = 1\n", ".venv/pyvenv.cfg": "home = x\n"})
    monkeypatch.chdir(tmp_path)
    site = root / ".venv" / "Lib" / "site-packages"
    entries = ["", str(tmp_path), str(root), str(root / "src"), str(root / ".vendor"), str(site), "/usr/lib/python3",
               str(root / ".venv")]
    # Amendment 6, R15 · the third argument is the running Python's library folders: the add-on's site-packages, not
    # the environment's root, which Windows also puts on sys.path and which is never a library folder.
    path = sec.import_path(entries, str(root), [str(site)])
    assert path == [str(site), "/usr/lib/python3"], "a venv inside the project is kept: the add-on may live there"
    assert sec.import_path(entries, str(root), []) == ["/usr/lib/python3"], "no Python folder there: all of it goes"


@pytest.mark.skipif(sys.platform != "win32", reason="drive letters are Windows'")
def test_an_entry_on_another_drive_is_not_inside_the_root(tmp_path):
    """R1 · `os.path.commonpath` refuses two drives: such an entry is simply not inside, never an error."""
    other = "Z:\\" if not str(tmp_path).upper().startswith("Z") else "Y:\\"
    assert _module().import_path([other + "lib"], str(tmp_path), []) == [other + "lib"]


def _alias(link: pathlib.Path, target: pathlib.Path) -> None:
    """A second name for a folder: a junction on Windows (no privilege needed), a symbolic link elsewhere."""
    if sys.platform == "win32":
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)
    else:
        os.symlink(target, link, target_is_directory=True)


def _planted(marks: pathlib.Path, name: str) -> str:
    return (f"import os, pathlib\npathlib.Path({str(marks)!r}, {name!r} + '-' + str(os.getpid())).write_text('ran')\n"
            f"raise ImportError('planted {name} ran')\n")


def test_a_project_scanned_through_a_junction_never_runs_its_own_modules(tmp_path, capsys, monkeypatch, bandit):
    """Amendment 4, R1 (a), MAIN's probe: the root reached through a junction while sys.path holds its real path (as
    PYTHONPATH or an old editable install puts it). At ac510e9f the child kept the real path and Bandit's `import
    yaml` ran the project's planted `yaml.py`."""
    marks = tmp_path / "marks"
    marks.mkdir()
    real = _project(tmp_path / "real", {"yaml.py": _planted(marks, "yaml"), "a.py": "x = eval('1')\n"}, "proj")
    _alias(tmp_path / "alias", tmp_path / "real")
    monkeypatch.syspath_prepend(str(real))
    code, _, err = _inspect(capsys, tmp_path / "alias" / "proj")
    report = _report()
    assert code == 0, err
    assert sorted(p.name for p in marks.iterdir()) == [], "the project's own yaml.py ran"
    assert report["code_check"]["state"] == "ran" and "SEC-003" in _sec(report), report["code_check"]


def test_a_hidden_folder_inside_the_project_on_the_path_never_runs(tmp_path, capsys, monkeypatch, bandit):
    """R1 (b): a `.vendor` the scan skips, on sys.path, holding a planted `yaml.py`."""
    marks = tmp_path / "marks"
    marks.mkdir()
    root = _project(tmp_path, {".vendor/yaml.py": _planted(marks, "vendor-yaml"), "a.py": "x = eval('1')\n"})
    monkeypatch.syspath_prepend(str(root / ".vendor"))
    report = _run(tmp_path, capsys, {})
    assert sorted(p.name for p in marks.iterdir()) == []
    assert report["code_check"]["state"] == "ran" and "SEC-003" in _sec(report), report["code_check"]
    assert root.exists()


def test_a_working_folder_reached_through_an_alias_is_dropped(tmp_path, capsys, monkeypatch, bandit):
    """R1 (c): the command run from a junction to a folder holding a planted `yaml.py`, whose real path is on
    sys.path."""
    marks = tmp_path / "marks"
    marks.mkdir()
    work = _project(tmp_path / "realwork", {"yaml.py": _planted(marks, "work-yaml")}, "here")
    _alias(tmp_path / "aliaswork", tmp_path / "realwork")
    monkeypatch.chdir(tmp_path / "aliaswork" / "here")
    monkeypatch.syspath_prepend(str(work))
    root = _project(tmp_path, {"a.py": "x = eval('1')\n"})
    code, _, err = _inspect(capsys, root)
    report = _report()
    assert code == 0, err
    assert sorted(p.name for p in marks.iterdir()) == []
    assert report["code_check"]["state"] == "ran" and "SEC-003" in _sec(report), report["code_check"]


# ── 4 · left out, counted, and taken in (D-b, D3) ───────────────────────────────────────────────────────────

@pytest.mark.parametrize("rel, is_test", [
    ("test_app.py", True), ("app_test.py", True), ("conftest.py", True), ("tests/helpers.py", True),
    ("pkg/test/util.py", True), ("src/tests/deep/x.py", True),
    ("app.py", False), ("testing.py", False), ("pkg/attest.py", False), ("contest.py", False),
    ("latest_tests.py", False), ("pkg/tests.py", True), ("tests.py", True), ("pkg/mytests.py", False)])
def test_a_test_file_is_named_so_or_sits_in_a_tests_folder(rel, is_test):
    """D-b · `test_*.py`, `*_test.py` or `conftest.py`, or a folder named `tests` or `test` between the scanned root
    and the file (a folder above the root does not count: the path is the scan's relative one). Amendment 4, R8 ·
    and `tests.py`."""
    assert _module().is_test_file(rel) is is_test


def test_asserts_in_test_files_and_least_certain_results_are_left_out_and_counted(tmp_path, capsys, bandit):
    files = {"tests/test_a.py": "def test_x():\n    assert 1\n    assert 2\n", "conftest.py": "assert True\n",
             "app/svc.py": "import requests\ndef f(user, url):\n    assert user\n    return requests.get(url)\n"}
    report = _run(tmp_path, capsys, files)
    block = report["code_check"]
    assert [w["file"] for w in _sec(report)["SEC-017"]] == ["app/svc.py"]
    assert block["left_out"] == {"assert_in_tests": 3, "low_confidence": 1}, block
    assert "SEC-099" not in _sec(report), "B113 (no timeout) is a LOW-confidence result: left out"
    code, _, err = _inspect(capsys, tmp_path / "project", "--security-all")
    every = _report()
    assert code == 0, err
    assert sorted(w["file"] for w in _sec(every)["SEC-017"]) == ["app/svc.py", "conftest.py", "tests/test_a.py",
                                                                 "tests/test_a.py"]
    assert "B113" in _tests_of(_sec(every)["SEC-099"])
    assert every["code_check"]["left_out"] == {"assert_in_tests": 0, "low_confidence": 0}
    assert every["code_check"]["all"] is True and block["all"] is False


def test_a_silenced_line_is_not_reported_but_counted(tmp_path, capsys, bandit):
    """D3 · `# nosec` and `# nosec B602`: Bandit's own counts, per file."""
    report = _run(tmp_path, capsys, {"app/n.py": (
        "import subprocess\ndef run(cmd, reply):\n"
        "    subprocess.call(cmd, shell=True)  # nosec B602\n"
        "    return eval(reply)  # nosec\n"), "app/m.py": "y = eval('2')\n"})
    assert "SEC-002" not in _sec(report) and [w["file"] for w in _sec(report)["SEC-003"]] == ["app/m.py"]
    assert report["code_check"]["silenced"] == {"results": 2, "files": [{"file": "app/n.py", "count": 2}]}


def test_a_file_bandit_could_not_read_is_named_with_its_reason(tmp_path, capsys, bandit):
    report = _run(tmp_path, capsys, {"app/bad.py": "def (:\n", "app/ok.py": "x = 1\n"})
    assert report["code_check"]["not_read"] == [{"file": "app/bad.py",
                                                 "reason": "syntax error while parsing AST from file"}]


def test_a_file_bandit_could_not_read_is_not_counted_as_read(tmp_path, capsys, bandit):
    """Amendment 4, R2 · `files_checked` is the files Bandit read: the scan's minus `not_read`. At ac510e9f three
    files, one with a syntax error, read as 3, and the page said "no hole in the 3 Python files it read"."""
    root = _project(tmp_path, {"ok1.py": "x = 1\n", "ok2.py": "y = 2\n", "broken.py": "def (:\n"})
    code, out, err = _inspect(capsys, root)
    block = _report()["code_check"]
    assert code == 0, err
    assert (block["files_checked"], [x["file"] for x in block["not_read"]]) == (2, ["broken.py"])
    assert "checked 2 Python files: 0 results, 1 not read" in out, out
    section = _html().split('id="h-security"', 1)[1].split("</section>", 1)[0]
    assert "Bandit found no hole in the 2 Python files it read." in section
    assert "<dt>Python files read</dt><dd>2</dd>" in section


def test_two_identical_places_are_one_place_and_one_result(tmp_path, capsys, bandit):
    """Amendment 4, R3 · two results of one test on one line are one place (file, line, function, test id, CWE,
    confidence, Bandit's severity): `results` equals the places the findings show. At ac510e9f: results 2, 1 place."""
    report = _run(tmp_path, capsys, {"m.py": f"user_{PW} = 'a1x'; admin_{PW} = 'b2y'\n"})
    [place] = _sec(report)["SEC-001"]
    assert (place["line"], place["test_id"]) == (1, "B105")
    assert report["code_check"]["results"] == 1
    assert [f["count"] for f in report["findings"] if f["id"] == "SEC-001"] == [1]


def test_an_assert_in_a_tests_module_is_left_out_and_counted(tmp_path, capsys, bandit):
    """Amendment 4, R8 · `tests.py`, Django's and unittest's usual test module, is a test file."""
    report = _run(tmp_path, capsys, {"app/tests.py": "def test_x():\n    assert 1\n", "app/a.py": "x = 1\n"})
    assert "SEC-017" not in _sec(report)
    assert report["code_check"]["left_out"]["assert_in_tests"] == 1


# ── 5 · on, off, missing, outside its range, broken, slow (D-a, D-d, D-f) ───────────────────────────────────

CODE_CHECK_KEYS = {"state", "why", "checker", "version", "range", "install", "files_checked", "results", "not_read",
                   "left_out", "silenced", "all"}


def test_the_code_check_block_and_the_report_stays_v1(tmp_path, capsys, bandit):
    """D-h · additive to foxy-inspect-v1."""
    report = _run(tmp_path, capsys, {"app/a.py": "x = eval('1')\n"})
    block = report["code_check"]
    assert report["schema"] == "foxy-inspect-v1" and set(block) == CODE_CHECK_KEYS
    assert (block["state"], block["why"], block["checker"]) == ("ran", "", "Bandit")
    assert block["range"] == ">=1.8.6,<2" and block["install"] == 'pip install "foxy-audit[security]"'
    assert block["files_checked"] == 1 and block["results"] == 1
    import bandit as real
    assert block["version"] == real.__version__


def test_no_security_turns_it_off_for_one_run_and_starts_nothing(tmp_path, capsys, monkeypatch, bandit):
    sec = _module()
    monkeypatch.setattr(sec, "run_child", lambda *a, **k: pytest.fail("the check ran"))
    report = _run(tmp_path, capsys, {"app/a.py": "x = eval('1')\n"}, "--no-security")
    assert (report["code_check"]["state"], report["code_check"]["why"]) == ("off", "--no-security")
    assert not _sec(report)


@pytest.mark.parametrize("value", ["off", "OFF", "0", "false", "No", " off "])
def test_the_setting_turns_it_off_as_the_sdk_reads_off(tmp_path, capsys, monkeypatch, value, bandit):
    """D-d · the SDK's own reading of "off" for a FOXY_* switch: `config._FALSEY` after strip and lower, as
    FOXY_ORG_POLICY and FOXY_INJECTION_CLASSIFIER read it."""
    monkeypatch.setenv("FOXY_INSPECT_SECURITY", value)
    report = _run(tmp_path, capsys, {"app/a.py": "x = eval('1')\n"})
    assert (report["code_check"]["state"], report["code_check"]["why"]) == ("off", "FOXY_INSPECT_SECURITY")
    assert not _sec(report)


@pytest.mark.parametrize("value", ["on", "1", "yes", "", "deep"])
def test_any_other_value_of_the_setting_leaves_it_on(tmp_path, capsys, monkeypatch, value, bandit):
    monkeypatch.setenv("FOXY_INSPECT_SECURITY", value)
    assert _run(tmp_path, capsys, {"app/a.py": "x = eval('1')\n"})["code_check"]["state"] == "ran"


def _hide_bandit(monkeypatch):
    """Every folder that holds Bandit leaves this process's import path: the add-on not installed."""
    monkeypatch.setattr(sys, "path", [p for p in sys.path if not os.path.isdir(os.path.join(p or ".", "bandit"))])


def test_without_the_add_on_the_report_names_the_one_extra_install(tmp_path, capsys, monkeypatch):
    """Amendment 2 · not an error, not a finding, not counted by --fail-on; the exit code is unchanged."""
    _hide_bandit(monkeypatch)
    code, out, err = _inspect(capsys, _project(tmp_path, {"app/a.py": "x = eval('1')\n"}), "--fail-on", "low")
    report = _report()
    block = report["code_check"]
    assert code == 0 and err == ""
    assert (block["state"], block["version"], block["files_checked"]) == ("needs_the_add_on", None, 0)
    assert 'pip install "foxy-audit[security]"' in out and "pip install &quot;foxy-audit[security]&quot;" in _html()
    assert report["summary"]["findings"] == 0


def _fake_bandit(tmp_path, version: str, body: str = "", core: bool = True, where=None) -> pathlib.Path:
    """A folder holding a package named bandit with this version's metadata, first on the import path."""
    where = where or tmp_path / f"fake-bandit-{version}"
    (where / "bandit" / "core").mkdir(parents=True)
    (where / f"bandit-{version}.dist-info").mkdir()
    (where / f"bandit-{version}.dist-info" / "METADATA").write_text(
        f"Metadata-Version: 2.1\nName: bandit\nVersion: {version}\n", encoding="utf-8")
    (where / "bandit" / "__init__.py").write_text(f"__version__ = {version!r}\n{body}", encoding="utf-8")
    if core:
        for name in ("__init__", "config", "constants", "manager"):
            (where / "bandit" / "core" / f"{name}.py").write_text("", encoding="utf-8")
    return where


@pytest.mark.parametrize("version", ["1.7.10", "1.8.5", "2.0.0"])
def test_a_bandit_outside_its_range_does_not_run_and_says_why(tmp_path, capsys, monkeypatch, version):
    """D-f · the version found and the range this foxy-audit reads; the outside Bandit is never imported, by the child
    (it would say so on its stderr: L77, H11 (a), the child writes no file) or by the parent (its marker file, rework
    1's R4)."""
    marker = tmp_path / "imported"
    monkeypatch.syspath_prepend(str(_fake_bandit(tmp_path, version, _marking(marker))))
    told = _child_stderr(monkeypatch)
    report = _run(tmp_path, capsys, {"app/a.py": "x = eval('1')\n"})
    block = report["code_check"]
    assert (block["state"], block["version"]) == ("did_not_run", version)
    assert version in block["why"] and ">=1.8.6,<2" in block["why"]
    assert told() == [] and not marker.exists() and not _sec(report)


def _marking(marker: pathlib.Path) -> str:
    """L77 rework 1, R4: a fake Bandit's body that says it was imported on its stderr (the child's channel) and in a
    marker file (the parent's: the child writes no file)."""
    return (f"import sys\nsys.stderr.write('fake: imported\\n')\n"
            f"try:\n    open({str(marker)!r}, 'w').close()\nexcept OSError:\n    pass\n")


def test_a_bandit_whose_library_changed_reads_did_not_run_never_a_crash(tmp_path, capsys, monkeypatch):
    """Amendment 3 · the calls the child makes (BanditManager, get_issue_list, metrics.data): a Bandit in range
    without them is "did not run", and the rest of the report is written."""
    monkeypatch.syspath_prepend(str(_fake_bandit(tmp_path, "1.9.9")))
    code, out, err = _inspect(capsys, _project(tmp_path, {"app/a.py": "x = eval('1')\n"}))
    block = _report()["code_check"]
    assert code == 0 and "Traceback" not in out + err
    assert (block["state"], block["version"]) == ("did_not_run", "1.9.9")
    assert block["why"] == "Bandit 1.9.9 did not answer as this foxy-audit reads it", block["why"]


#: A Bandit library of the shape the child reads, answering one result per file with the fields given.
_WORKING_CORE = {
    "config": "class BanditConfig:\n    pass\n",
    "constants": "LOW, MEDIUM, HIGH = 'LOW', 'MEDIUM', 'HIGH'\n",
    "manager": (
        "class _Cwe:\n    id = {cwe!r}\n"
        "class _Issue:\n"
        "    def __init__(self, fname):\n"
        "        self.fname, self.lineno, self.test_id = fname, {line!r}, {test_id!r}\n"
        "        self.severity, self.confidence, self.cwe = {severity!r}, 'HIGH', _Cwe()\n"
        "class _Metrics:\n    data = {{'_totals': {{'nosec': 0, 'skipped_tests': 0}}}}\n"
        "class BanditManager:\n"
        "    def __init__(self, config, agg_type, quiet=False):\n"
        "        self.files_list, self.metrics = [], _Metrics()\n"
        "    def run_tests(self):\n        pass\n"
        "    def get_issue_list(self, sev_level, conf_level):\n"
        "        return [_Issue(f) for f in self.files_list]\n"
        "    def get_skipped(self):\n        return [(f, {reason!r}) for f in self.files_list] if {reason!r} else []\n"),
}


def _scheme_path(prefix: pathlib.Path, key: str, scheme: str | None = None) -> str:
    """Where this platform's install scheme (or ``scheme``) puts ``key`` (purelib, platstdlib) for an environment
    rooted at ``prefix``, the other bases those of the running Python."""
    given = {"base": str(prefix), "platbase": str(prefix), "installed_base": sys.base_prefix,
             "installed_platbase": sys.base_exec_prefix}
    return (sysconfig.get_paths(scheme, vars=given) if scheme else sysconfig.get_paths(vars=given))[key]


def _purelib(prefix: pathlib.Path) -> str:
    """L77, H11 (c): where a venv rooted at ``prefix`` puts its libraries: the `venv` scheme where sysconfig has it,
    else `posix_prefix` or `nt`, never this Python's default (Debian's `posix_local`)."""
    names = sysconfig.get_scheme_names()
    return _scheme_path(prefix, "purelib", "venv" if "venv" in names else ("nt" if os.name == "nt" else "posix_prefix"))


def _working_bandit(where: pathlib.Path, version: str = "1.9.9", module_version: str | None = None, body: str = "",
                    reason: str | None = None, **fields) -> pathlib.Path:
    """A Bandit library of the shape the child reads, in ``where``: its metadata says ``version``, its module
    ``module_version`` (the same by default), one result per file with ``fields``, and with ``reason`` every file is
    also one Bandit could not read, for that reason."""
    _fake_bandit(where.parent, version, body, core=False, where=where)
    if module_version is not None:
        (where / "bandit" / "__init__.py").write_text(f"__version__ = {module_version!r}\n{body}", encoding="utf-8")
    values = {"test_id": "B307", "severity": "MEDIUM", "line": 1, "cwe": 78, "reason": reason, **fields}
    for name, text in _WORKING_CORE.items():
        (where / "bandit" / "core" / f"{name}.py").write_text(text.format(**values), encoding="utf-8")
    (where / "bandit" / "core" / "__init__.py").write_text("", encoding="utf-8")
    return where


@pytest.mark.parametrize("fields, state", [
    (dict(test_id="B307", severity="MEDIUM", line=1, cwe=78), "ran"),
    (dict(test_id="c4n4ry75Q", severity="MEDIUM", line=1, cwe=78), "did_not_run"),
    (dict(test_id="B307", severity="CRITICAL", line=1, cwe=78), "did_not_run"),
    (dict(test_id="B307", severity="MEDIUM", line="c4n4ry75Q", cwe=78), "did_not_run"),
    (dict(test_id="B307", severity="MEDIUM", line=1, cwe="c4n4ry75Q"), "did_not_run"),
])
def test_a_result_of_a_shape_this_version_does_not_read_is_did_not_run(tmp_path, capsys, monkeypatch, fields, state):
    """Falsification (M34) · a Bandit in range whose answer holds a value this version does not read (a test id
    that is not B and three digits, an unknown severity, a line or CWE that is not a number) is "did not run", and
    the value reaches no report. The first case, well formed, is the control: the fake library is read as Bandit's."""
    where = _working_bandit(tmp_path / "fake-bandit-1.9.9", **fields)
    monkeypatch.syspath_prepend(str(where))
    report = _run(tmp_path, capsys, {"app/a.py": "x = 1\n"})
    assert report["code_check"]["state"] == state, report["code_check"]
    if state == "ran":
        assert [(w["file"], w["test_id"], w["cwe"]) for w in _sec(report)["SEC-003"]] == [("app/a.py", "B307", 78)]
    else:
        assert not _sec(report) and "c4n4ry75Q" not in json.dumps(report) + _html()


def test_an_add_on_in_a_virtual_environment_inside_the_project_still_serves(tmp_path, capsys, monkeypatch):
    """Amendment 4, R1 · the exception, end to end: the running Python's environment inside the scanned project (its
    `.venv`), where the add-on lives, stays on the child's path. Falsification (W07) found only the unit test held
    it: `check` could pass no Python folder and nothing went red. A Bandit library of the shape the child reads sits
    in that environment and answers B307 for every file; this machine's own Bandit (1.9.4) would find nothing here."""
    root = _project(tmp_path, {"app/a.py": "x = 1\n"})
    # Amendment 6, R15 · where this platform puts that environment's site-packages, now named a library folder.
    site = _working_bandit(pathlib.Path(_purelib(root / ".venv")))
    monkeypatch.syspath_prepend(str(site))
    monkeypatch.setattr(sys, "prefix", str(root / ".venv"))
    code, _, err = _inspect(capsys, root)
    report = _report()
    assert code == 0, err
    assert (report["code_check"]["state"], report["code_check"]["version"]) == ("ran", "1.9.9"), report["code_check"]
    assert [(w["file"], w["test_id"]) for w in _sec(report)["SEC-003"]] == [("app/a.py", "B307")]


def test_the_child_names_each_bandit_call_it_makes():
    """The library surface Step 0 found the same in 1.8.6 and 1.9.4; a change to it lands in the test above."""
    child = _module().CHILD
    for call in ("manager.BanditManager(config.BanditConfig(), ", "mgr.files_list", "mgr.run_tests()",
                 "mgr.get_issue_list(", "mgr.get_skipped()", "mgr.metrics.data", "bandit.__version__"):
        assert call in child, call


def test_a_bandit_that_never_finishes_did_not_run_and_leaves_no_process(tmp_path, capsys, monkeypatch):
    """D-a · the timeout (600 s, shortened here): "timed out", and the child is gone (a Windows venv's python.exe
    is a launcher, so the pid the child gives is the one checked; L77, H11 (a): on its stderr, as it writes no file)."""
    sec = _module()
    monkeypatch.syspath_prepend(str(_fake_bandit(
        tmp_path, "1.9.9", "import os, sys, time\nsys.stderr.write('fake: ' + str(os.getpid()) + '\\n')\n"
                           "sys.stderr.flush()\ntime.sleep(60)\n")))
    monkeypatch.setattr(sec, "TIMEOUT_SECONDS", 3)
    told = _child_stderr(monkeypatch)
    started = time.monotonic()
    report = _run(tmp_path, capsys, {"app/a.py": "x = eval('1')\n"})
    assert time.monotonic() - started < 30
    block = report["code_check"]
    assert (block["state"], block["why"]) == ("did_not_run", "timed out: Bandit did not finish in 3 s")
    [pid] = map(int, told())
    deadline = time.monotonic() + 10
    while _alive(pid) and time.monotonic() < deadline:
        time.sleep(0.2)
    assert not _alive(pid), "the child outlived its timeout"


def _alive(pid: int) -> bool:
    if sys.platform == "win32":
        out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True).stdout
        return str(pid) in out
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def test_the_check_opens_no_socket_and_starts_no_program_even_when_bandit_tries(tmp_path, capsys, monkeypatch):
    """No network, nothing run: the child refuses both before Bandit is imported. A Bandit that connects to a
    listening socket here and starts a program reaches neither."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    listener.settimeout(2)
    port = listener.getsockname()[1]
    started = tmp_path / "started"
    # Falsification (M07) found the first version's fake never ran: its nested quotes were a SyntaxError, so the
    # test stayed green with the hook removed. Each line is built with repr now, and the fake proves it ran. L77
    # (H11 (a), #767): the child writes no file, so the fake says it ran, and what it reached, on its stderr.
    program = f"open({str(started)!r}, 'w').close()"
    body = (f"import socket, subprocess, sys\n"
            f"sys.stderr.write('fake: ran\\n')\n"
            f"try:\n    socket.create_connection(('127.0.0.1', {port}), timeout=2)\n"
            f"    sys.stderr.write('fake: reached\\n')\nexcept Exception:\n    pass\n"
            f"try:\n    subprocess.run([sys.executable, '-c', {program!r}])\nexcept Exception:\n    pass\n")
    compile(body, "fake", "exec")
    monkeypatch.syspath_prepend(str(_fake_bandit(tmp_path, "1.9.9", body)))
    told = _child_stderr(monkeypatch)
    report = _run(tmp_path, capsys, {"app/a.py": "x = 1\n"})
    try:
        listener.accept()
        connected = True
    except OSError:
        connected = False
    finally:
        listener.close()
    assert told() == ["ran"], ("the fake Bandit never ran, or reached the network", told())
    assert not connected, "the child reached the network"
    assert not started.exists(), "the child started a program"
    assert report["code_check"]["state"] == "did_not_run"


def _child_stderr(monkeypatch):
    """What the code check's child wrote on its stderr (which the check reads and drops), line by line, read through
    a spy on the one `subprocess.run` that starts it."""
    sec = _module()
    seen: list = []
    real = subprocess.run

    def spy(cmd, *a, **k):
        child = "-c" in cmd and cmd[cmd.index("-c") + 1] == sec.CHILD
        try:
            done = real(cmd, *a, **k)
        except subprocess.TimeoutExpired as stopped:      # what a child killed at its timeout had written
            if child:
                seen.append((stopped.stderr or b"").decode("utf-8", "replace"))
            raise
        if child:
            seen.append(done.stderr.decode("utf-8", "replace"))
        return done
    monkeypatch.setattr(sec.subprocess, "run", spy)
    return lambda: [line[len("fake: "):] for text in seen for line in text.splitlines() if line.startswith("fake: ")]


# ── 6 · counted like every finding, shown on the page and the terminal ──────────────────────────────────────

def test_fail_on_counts_the_sec_findings(tmp_path, capsys, bandit):
    root = _project(tmp_path, {"app/a.py": "x = eval('1')\n"})
    assert _inspect(capsys, root, "--fail-on", "high")[0] == 1, "SEC-003 is high"
    assert _inspect(capsys, root, "--fail-on", "high", "--no-security")[0] == 0


def test_the_terminal_names_the_code_check(tmp_path, capsys, monkeypatch, bandit):
    root = _project(tmp_path, {"app/a.py": "x = eval('1')\n", "tests/test_a.py": "assert 1\n"})
    _, out, _ = _inspect(capsys, root)
    import bandit as real
    line = [x for x in out.splitlines() if x.strip().startswith("security")]
    assert line == [f"  security: Bandit {real.__version__} checked 2 Python files: 1 result, 1 left out "
                    "(--security-all shows it), 0 silenced by # nosec"], out
    assert re.search(r"SEC-003\s+high\s+Text is run as Python code \(1\)\s+app/a\.py:1", out)
    _, out, _ = _inspect(capsys, root, "--no-security")
    assert "  security: off for this run (--no-security)" in out.splitlines()


def test_the_page_has_a_section_for_the_code_check_and_lists_twenty_places(tmp_path, capsys, bandit):
    """D-g · 20 places per finding on the page, every place in the JSON."""
    lines = "".join(f"x{i} = eval('{i}')\n" for i in range(25))
    report = _run(tmp_path, capsys, {"app/a.py": lines})
    html = _html()
    assert len(_sec(report)["SEC-003"]) == 25
    assert ">Security holes in the code<" in html
    section = html.split('id="h-security"', 1)[1].split("</section>", 1)[0]
    assert section.count("app/a.py:") == 20 and "and 5 more places, listed in report.json" in section
    assert 'id="sec-003"' in section, "the SEC- findings are in this section"
    findings = html.split('id="h-findings"', 1)[1].split("</section>", 1)[0]
    assert "sec-003" not in findings


@pytest.mark.parametrize("state, setup, said", [
    ("off", "--no-security", "turned off for this run with --no-security"),
    ("needs_the_add_on", "hide", "pip install &quot;foxy-audit[security]&quot;"),
])
def test_the_page_says_when_the_check_did_not_run(tmp_path, capsys, monkeypatch, state, setup, said):
    flags = [setup] if setup.startswith("--") else []
    if setup == "hide":
        _hide_bandit(monkeypatch)
    report = _run(tmp_path, capsys, {"app/a.py": "x = 1\n"}, *flags)
    assert report["code_check"]["state"] == state
    section = _html().split('id="h-security"', 1)[1].split("</section>", 1)[0]
    assert said in section


# ── 7 · rework 2 (f6-security-holes.md, Amendment 5) ────────────────────────────────────────────────────────

def test_a_python_folder_keeps_nothing_of_a_project_it_holds():
    """R9 · an entry inside a running Python's folder stays only when that folder is the scanned root or inside it.
    A project that sits inside the prefix (an app at /usr/src/app under a system Python's /usr) keeps nothing."""
    sec = _module()
    pyhome = pathlib.Path("C:/pyhome") if sys.platform == "win32" else pathlib.Path("/pyhome")
    proj = pyhome / "src" / "app"
    assert sec.import_path([str(proj), str(proj / "lib")], str(proj), [str(pyhome)]) == []
    venv = proj / ".venv"
    assert sec.import_path([str(venv / "site")], str(proj), [str(pyhome), str(venv)]) == [str(venv / "site")]


def test_a_project_inside_the_running_pythons_prefix_never_runs_its_modules(tmp_path, capsys, monkeypatch, bandit):
    """R9, MAIN's probe2.py end to end: `sys.prefix` is a folder that holds the project, the project is on sys.path
    (PYTHONPATH=/usr/src/app). At 0be2f36a the child kept the project and ran its planted yaml.py."""
    marks = tmp_path / "marks"
    marks.mkdir()
    pyhome = tmp_path / "pyhome"
    proj = _project(pyhome / "src", {"yaml.py": _planted(marks, "prefix-yaml"), "a.py": "x = eval('1')\n"}, "app")
    monkeypatch.setattr(sys, "prefix", str(pyhome))
    monkeypatch.syspath_prepend(str(proj))
    code, _, err = _inspect(capsys, proj)
    report = _report()
    assert code == 0, err
    assert sorted(p.name for p in marks.iterdir()) == [], "the project's own yaml.py ran"
    assert report["code_check"]["state"] == "ran" and "SEC-003" in _sec(report), report["code_check"]


def test_the_child_starts_without_site(tmp_path, capsys, monkeypatch):
    """R10 · `-I -S`: no `site` in the child, so no .pth file and no editable-install finder runs before the audit
    hook. A Bandit library of the shape the child reads says what it saw (on its stderr: L77, H11 (a))."""
    body = ("import json, sys\n"
            "sys.stderr.write('fake: ' + json.dumps({'site': 'site' in sys.modules, 'no_site': sys.flags.no_site}) "
            "+ '\\n')\n")
    monkeypatch.syspath_prepend(str(_working_bandit(tmp_path / "fake", body=body)))
    told = _child_stderr(monkeypatch)
    report = _run(tmp_path, capsys, {"app/a.py": "x = 1\n"})
    assert report["code_check"]["state"] == "ran", report["code_check"]
    assert [json.loads(line) for line in told()] == [{"site": False, "no_site": 1}]


def test_identical_raw_results_are_merged_before_anything_is_counted(tmp_path, capsys, bandit):
    """R11 · two asserts on one line of a test file: 1 left out; with --security-all, 1 result and 1 place."""
    files = {"tests/test_a.py": "def test_x():\n    assert 1; assert 2\n", "app/a.py": "x = 1\n"}
    report = _run(tmp_path, capsys, files)
    assert report["code_check"]["left_out"]["assert_in_tests"] == 1, report["code_check"]
    code, _, err = _inspect(capsys, tmp_path / "project", "--security-all")
    every = _report()
    assert code == 0, err
    assert every["code_check"]["results"] == 1 and len(_sec(every)["SEC-017"]) == 1, every["code_check"]


@pytest.mark.parametrize("given, kept", [
    ("syntax error while parsing AST from file", "syntax error while parsing AST from file"),
    ("exception while scanning file", "exception while scanning file"),
    ("Permission denied", "Bandit could not read it"),
    ("c4n4ry78Q in a reason", "Bandit could not read it")])
def test_a_reason_reaches_the_report_only_as_bandits_known_words(tmp_path, capfd, monkeypatch, given, kept):
    """R12 · a reason in `not_read` is one of Bandit's two known texts, or "Bandit could not read it": an operating
    system's error text, or anything a Bandit might put there, never reaches the report or the terminal."""
    monkeypatch.syspath_prepend(str(_working_bandit(tmp_path / "fake", reason=given)))
    code, out, err = _inspect(capfd, _project(tmp_path, {"app/a.py": "x = 1\n"}))
    report = _report()
    assert code == 0, err
    assert report["code_check"]["not_read"] == [{"file": "app/a.py", "reason": kept}]
    assert report["code_check"]["files_checked"] == 0
    for where, text in (("json", json.dumps(report)), ("html", _html()), ("stdout", out), ("stderr", err)):
        assert "c4n4ry78Q" not in text and "Permission denied" not in text, where


@pytest.mark.parametrize("metadata_version, module_version, state, version", [
    ("1.9.9", "1.9.9", "ran", "1.9.9"),
    ("1.10.0rc1+local.2", "1.10.0rc1+local.2", "ran", "1.10.0rc1+local.2"),
    ("1.9.9", "1.9.9/c4n4ry79Q", "did_not_run", "1.9.9"),
    ("1.9.9 c4n4ry79Q", "1.9.9", "did_not_run", None),
    ("1.9.9-" + "x" * 17, "1.9.9", "did_not_run", None)])
def test_a_version_reaches_the_report_only_in_a_versions_shape(tmp_path, capfd, monkeypatch, metadata_version,
                                                               module_version, state, version):
    r"""R12 · Bandit's version, from its metadata and from the child, is kept only when it reads `\d+(\.\d+){0,3}`
    and at most 16 of `[0-9A-Za-z.+-]`; otherwise "did not answer as this foxy-audit reads it"."""
    monkeypatch.syspath_prepend(str(_working_bandit(tmp_path / "fake", metadata_version, module_version)))
    code, out, err = _inspect(capfd, _project(tmp_path, {"app/a.py": "x = 1\n"}))
    report = _report()
    block = report["code_check"]
    assert code == 0, err
    assert (block["state"], block["version"]) == (state, version), block
    if state == "did_not_run":
        assert block["why"].endswith("did not answer as this foxy-audit reads it"), block["why"]
    for where, text in (("json", json.dumps(report)), ("html", _html()), ("stdout", out), ("stderr", err)):
        assert "c4n4ry79Q" not in text and "x" * 17 not in text, where


def test_the_empty_sentence_says_the_count_and_what_was_left_out(tmp_path, capsys, bandit):
    """R14 · the exact words: "file" or "files" by the count, and a second sentence when something was left out."""
    _run(tmp_path / "one", capsys, {"a.py": "x = 1\n"})
    section = _html().split('id="h-security"', 1)[1].split("</section>", 1)[0]
    assert '<p class="empty">Bandit found no hole in the 1 Python file it read.</p>' in section
    _run(tmp_path / "two", capsys, {"a.py": "x = 1\n", "tests/test_a.py": "assert 1\n"})
    section = _html().split('id="h-security"', 1)[1].split("</section>", 1)[0]
    assert ('<p class="empty">Bandit found no hole to show in the 2 Python files it read. What was left out is '
            "counted above.</p>") in section


# ── 8 · rework 3 (f6-security-holes.md, Amendment 6): the child's import path by identity ──────────────────────

def _no_marks(marks: pathlib.Path) -> list:
    return sorted(p.name for p in marks.iterdir())


@pytest.mark.parametrize("where", ["root", "src", "platstdlib"])
def test_a_project_whose_root_is_the_running_pythons_prefix_never_runs_its_modules(tmp_path, capsys, monkeypatch,
                                                                                   bandit, where):
    """R15, MAIN's probe3.py end to end: `python -m venv .` in the project makes its root the running Python's
    prefix, and Windows puts that root on sys.path. A planted `yaml.py` at the root, in `src` (as an editable install
    puts it), or in the folder the scheme calls `platstdlib` for that prefix (a venv's own `Lib` on Windows, where a
    project's `lib` folder merges) never runs. At e2a69a1a the Python folder that is the root kept all of it."""
    marks = tmp_path / "marks"
    marks.mkdir()
    proj = _project(tmp_path, {"a.py": "x = eval('1')\n"})
    folder = {"root": proj, "src": proj / "src",
              "platstdlib": pathlib.Path(_scheme_path(proj, "platstdlib"))}[where]
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "yaml.py").write_text(_planted(marks, "prefix-" + where), encoding="utf-8")
    monkeypatch.setattr(sys, "prefix", str(proj))
    monkeypatch.syspath_prepend(str(folder))
    code, _, err = _inspect(capsys, proj)
    report = _report()
    assert code == 0, err
    assert _no_marks(marks) == [], "the project's own yaml.py ran"
    assert report["code_check"]["state"] == "ran" and "SEC-003" in _sec(report), report["code_check"]


def test_a_venv_made_in_a_project_subfolder_never_runs_its_modules(tmp_path, capsys, monkeypatch, bandit):
    """R15, probe4.py subvenv: `cd proj/svc` then `python -m venv .`: the running Python's prefix is a folder inside
    the project, on sys.path, holding a planted `yaml.py`. A prefix is never a library folder."""
    marks = tmp_path / "marks"
    marks.mkdir()
    proj = _project(tmp_path, {"a.py": "x = eval('1')\n", "svc/yaml.py": _planted(marks, "subvenv")})
    monkeypatch.setattr(sys, "prefix", str(proj / "svc"))
    monkeypatch.syspath_prepend(str(proj / "svc"))
    code, _, err = _inspect(capsys, proj)
    report = _report()
    assert code == 0, err
    assert _no_marks(marks) == [], "the project's own yaml.py ran"
    assert report["code_check"]["state"] == "ran" and "SEC-003" in _sec(report), report["code_check"]


@pytest.mark.skipif(sys.platform != "win32", reason="the extended-length prefix is Windows'")
def test_an_entry_spelled_with_the_extended_length_prefix_is_dropped(tmp_path, capsys, monkeypatch, bandit):
    r"""R15, probe4.py prefix: `\\?\C:\...` for the project's root; `realpath` keeps the prefix on one side only, and
    the folders then read as two drives."""
    marks = tmp_path / "marks"
    marks.mkdir()
    proj = _project(tmp_path, {"a.py": "x = eval('1')\n", "yaml.py": _planted(marks, "extended")})
    monkeypatch.syspath_prepend("\\\\?\\" + str(proj))
    code, _, err = _inspect(capsys, proj)
    report = _report()
    assert code == 0, err
    assert _no_marks(marks) == [], "the project's own yaml.py ran"
    assert report["code_check"]["state"] == "ran" and "SEC-003" in _sec(report), report["code_check"]


@pytest.mark.skipif(sys.platform != "win32", reason="the extended-length prefix is Windows'")
def test_the_extended_length_prefix_is_taken_off_where_identity_cannot_decide(tmp_path):
    r"""R15 · a folder that cannot be read has no identity, so the real path alone decides, with `\\?\` taken off.
    Falsification found the end-to-end test above stays green with the strip off, since identity drops an existing
    folder spelled with the prefix; this holds the strip by itself. Red at e2a69a1a: both entries kept."""
    root = str(tmp_path / "nowhere" / "proj")
    assert _module().import_path(["\\\\?\\" + root, "\\\\?\\" + root + "\\src"], root, []) == []


def test_the_roots_parent_on_the_path_never_imports_the_root(tmp_path, capsys, monkeypatch, bandit):
    """R15, probe4.py ancestor: the scanned root's parent on sys.path, and the root a package named `yaml`: Bandit's
    `import yaml` would import the project itself. A folder that holds the root is on the project's line."""
    marks = tmp_path / "marks"
    marks.mkdir()
    root = _project(tmp_path / "libs", {"__init__.py": _planted(marks, "ancestor"), "a.py": "x = eval('1')\n"},
                    "yaml")
    monkeypatch.syspath_prepend(str(tmp_path / "libs"))
    code, _, err = _inspect(capsys, root)
    report = _report()
    assert code == 0, err
    assert _no_marks(marks) == [], "the project, a package named yaml, was imported"
    assert report["code_check"]["state"] == "ran" and "SEC-003" in _sec(report), report["code_check"]


def test_the_same_folder_in_another_letter_case_is_dropped_by_identity(tmp_path, monkeypatch):
    """R15 · on macOS `normcase` does nothing and `realpath` keeps the case as typed, so the root spelled in other
    letters reads as another folder by name. Its identity (`st_dev`, `st_ino`) is the root's: dropped."""
    root = _project(tmp_path, {"a.py": "x = 1\n"})
    other = str(root).upper() if str(root) != str(root).upper() else str(root).lower()
    if not os.path.exists(other) or not os.path.samefile(other, root):
        pytest.skip("this file system tells letter cases apart")
    monkeypatch.setattr(os.path, "normcase", lambda p: p)
    monkeypatch.setattr(os.path, "realpath", os.path.abspath)
    assert _module().import_path([other, str(tmp_path / "elsewhere")], str(root), []) == [str(tmp_path / "elsewhere")]


def test_a_library_folder_that_is_the_root_or_holds_it_keeps_nothing(tmp_path):
    """R15 · an entry on the project's line stays only inside a library folder that neither is the scanned root nor
    holds it. At e2a69a1a a Python folder that was the root kept everything inside it."""
    sec = _module()
    pyhome = tmp_path / "pyhome"
    proj = pyhome / "src" / "app"
    proj.mkdir(parents=True)
    entries = [str(proj), str(proj / "lib"), str(proj / "x" / "y")]
    assert sec.import_path(entries, str(proj), [str(proj)]) == [], "a library folder that is the root"
    assert sec.import_path(entries, str(proj), [str(pyhome)]) == [], "a library folder that holds the root"
    assert sec.import_path(entries, str(proj), [str(proj / "x")]) == [str(proj / "x" / "y")], "one inside it"


def test_the_library_folders_are_the_running_pythons_and_never_a_prefix():
    """R15 · sysconfig's stdlib, purelib and platlib, site's site-packages for the four prefixes, the user site, and
    on Windows the base's DLLs; never a prefix itself (Windows' `site.getsitepackages()` names it), never
    `platstdlib` unless it is also one of the others."""
    import site
    sec = _module()

    def real(p):
        return os.path.normcase(os.path.realpath(p))
    folders = {real(p) for p in sec.library_folders()}
    prefixes = {real(p) for p in (sys.prefix, sys.exec_prefix, sys.base_prefix, sys.base_exec_prefix)}
    assert not folders & prefixes, sorted(folders & prefixes)
    paths = sysconfig.get_paths()
    for key in ("stdlib", "purelib", "platlib"):
        assert real(paths[key]) in folders, key
    others = {real(paths[k]) for k in ("stdlib", "purelib", "platlib")} | {real(p) for p in site.getsitepackages()}
    assert real(paths["platstdlib"]) in others or real(paths["platstdlib"]) not in folders, "platstdlib on its own"
    assert real(site.getusersitepackages()) in folders
    if sys.platform == "win32":
        assert real(os.path.join(sys.base_exec_prefix, "DLLs")) in folders


def test_an_add_on_in_a_venv_made_in_the_projects_root_still_serves(tmp_path, capsys, monkeypatch):
    """R15, the rule's other direction (probe5.py root): `python -m venv .` in the project, the add-on in that
    environment's site-packages, the root itself on sys.path as Windows puts it. The site-packages is a library
    folder that is neither the root nor holds it, so the Bandit there runs; the root is dropped."""
    root = _project(tmp_path, {"app/a.py": "x = 1\n"})
    site = _working_bandit(pathlib.Path(_purelib(root)))
    monkeypatch.setattr(sys, "prefix", str(root))
    monkeypatch.syspath_prepend(str(site))
    monkeypatch.syspath_prepend(str(root))
    code, _, err = _inspect(capsys, root)
    report = _report()
    assert code == 0, err
    assert (report["code_check"]["state"], report["code_check"]["version"]) == ("ran", "1.9.9"), report["code_check"]
    assert [(w["file"], w["test_id"]) for w in _sec(report)["SEC-003"]] == [("app/a.py", "B307")]


def test_this_file_compiles_with_no_warning():
    """R16 · a docstring holding a backslash escape Python does not know is a SyntaxWarning on 3.12 and later (one
    was in the gate's log): this file compiles clean, warnings as errors."""
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        compile(pathlib.Path(__file__).read_text(encoding="utf-8"), __file__, "exec")


# ── 9 · L74 (f6-security-holes.md, Amendment 8, B10): #748, the range held on the Bandit the child imports ────────

def test_a_stale_metadata_folder_never_lets_a_bandit_outside_the_range_run(tmp_path, capsys, monkeypatch):
    """#748 · an early path entry holding only `bandit-1.8.6.dist-info` (an uninstall left half done) and a later one
    holding a Bandit 2 package with its own metadata: the version is read beside the package the child would import,
    so the 2.x code is never imported, and the report says which Bandit it found."""
    marker = tmp_path / "imported"
    later = _fake_bandit(tmp_path, "2.0.0", _marking(marker))   # L77, H11 (a) and rework 1's R4
    stale = tmp_path / "stale" / "bandit-1.8.6.dist-info"
    stale.mkdir(parents=True)
    (stale / "METADATA").write_text("Metadata-Version: 2.1\nName: bandit\nVersion: 1.8.6\n", encoding="utf-8")
    # Both ahead of the real Bandit, which is never hidden: `_hide_bandit` sets sys.path, and syspath_prepend after it
    # wrote the hidden path back into the real list at teardown, so later tests lost site-packages (measured).
    monkeypatch.syspath_prepend(str(later))
    monkeypatch.syspath_prepend(str(stale.parent))
    told = _child_stderr(monkeypatch)
    report = _run(tmp_path, capsys, {"app/a.py": "x = eval('1')\n"})
    block = report["code_check"]
    assert told() == [] and not marker.exists(), "the Bandit outside the range was imported"
    assert (block["state"], block["version"]) == ("did_not_run", "2.0.0"), block
    assert block["why"] == "Bandit 2.0.0 is installed, and this foxy-audit reads Bandit >=1.8.6,<2"


@pytest.mark.parametrize("entry_points", [False, True])
def test_an_older_stale_metadata_folder_is_named_for_what_it_does(tmp_path, capsys, monkeypatch, bandit,
                                                                  entry_points):
    """R17 (#748, Amendment 9) · Bandit sets its own `__version__` from `metadata.version("bandit")`, the first
    metadata on the path, so a `bandit-1.7.0.dist-info` left before the real Bandit never refuses it as "Bandit 1.7.0
    is installed": the one version read and shown is the one beside the package. Bandit also takes its list of checks
    from that first copy: 0 of them without its `entry_points.txt`, the stale copy's 42 with it (MAIN, Amendment 10).
    So the check does not run, and R27's words say why in both layouts."""
    from importlib import metadata
    real = metadata.version("bandit")
    stale = tmp_path / "stale" / "bandit-1.7.0.dist-info"
    stale.mkdir(parents=True)
    (stale / "METADATA").write_text("Metadata-Version: 2.1\nName: bandit\nVersion: 1.7.0\n", encoding="utf-8")
    if entry_points:
        (stale / "entry_points.txt").write_text(metadata.distribution("bandit").read_text("entry_points.txt"),
                                                encoding="utf-8")
    monkeypatch.syspath_prepend(str(stale.parent))
    report = _run(tmp_path, capsys, {"app/a.py": "x = eval('1')\n"})
    block = report["code_check"]
    assert (block["state"], block["version"]) == ("did_not_run", real), block
    assert block["why"] == (f"Bandit {real} is installed, but another copy's metadata comes first on the path, and "
                            "Bandit takes its list of checks from that copy"), block["why"]
    assert "1.7.0" not in json.dumps(report)


def test_the_childs_own_bandit_version_is_neither_held_nor_shown(tmp_path, capsys, monkeypatch):
    """R17 (Amendment 9) · a package whose metadata beside it says 1.9.9 and whose own `__version__` says 2.0.0: the
    check runs, and the report shows 1.9.9. (L74's first build refused it as "Bandit 2.0.0 is installed".)"""
    where = _fake_bandit(tmp_path, "1.9.9")
    (where / "bandit" / "__init__.py").write_text("__version__ = '2.0.0'\n", encoding="utf-8")
    core = {"config": "class BanditConfig:\n    pass\n",
            "constants": "LOW = 'LOW'\n",
            "manager": ("class _Metrics:\n    data = {}\n\n\n"
                        "class BanditManager:\n"
                        "    def __init__(self, *a, **k):\n"
                        "        self.files_list = []\n"
                        "        self.metrics = _Metrics()\n\n"
                        "    def run_tests(self):\n        pass\n\n"
                        "    def get_issue_list(self, **k):\n        return []\n\n"
                        "    def get_skipped(self):\n        return []\n")}
    for name, text in core.items():
        (where / "bandit" / "core" / f"{name}.py").write_text(text, encoding="utf-8")
    monkeypatch.syspath_prepend(str(where))                  # ahead of the real Bandit, as above
    report = _run(tmp_path, capsys, {"app/a.py": "x = 1\n"})
    block = report["code_check"]
    assert (block["state"], block["version"]) == ("ran", "1.9.9"), block
    assert "2.0.0" not in json.dumps(report)


# ── 10 · L74 rework 2 (f6-security-holes.md, Amendment 10: R28, R29) ─────────────────────────────────────────

def _path_without_bandit() -> list:
    """This process's path with every folder that holds Bandit left out: set it whole with monkeypatch.setattr, never
    followed by syspath_prepend (whose teardown would write the hidden path into the real list, L74 rework 1)."""
    return [p for p in sys.path if not os.path.isdir(os.path.join(p or ".", "bandit"))]


def test_a_namespace_bandit_folder_is_no_bandit(tmp_path, capsys, monkeypatch):
    """R28 · a `bandit` folder with no `__init__.py` (an unfinished uninstall can leave one) is a namespace package,
    not Bandit: the report names the one extra install, as at 76aec1fb."""
    left = tmp_path / "left"
    (left / "bandit" / "core").mkdir(parents=True)
    monkeypatch.setattr(sys, "path", [str(left)] + _path_without_bandit())
    report = _run(tmp_path, capsys, {"app/a.py": "x = eval('1')\n"})
    assert report["code_check"]["state"] == "needs_the_add_on", report["code_check"]


def test_a_bandit_package_without_metadata_beside_it_says_so(tmp_path, capsys, monkeypatch):
    """R28 · Bandit's code in one folder and its metadata in another (as an editable install through a `.pth` line):
    did not run, in its own words, never "did not answer"."""
    code = _fake_bandit(tmp_path, "1.9.9")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (code / "bandit-1.9.9.dist-info").rename(elsewhere / "bandit-1.9.9.dist-info")
    monkeypatch.syspath_prepend(str(elsewhere))
    monkeypatch.syspath_prepend(str(code))
    report = _run(tmp_path, capsys, {"app/a.py": "x = 1\n"})
    block = report["code_check"]
    assert (block["state"], block["why"]) == ("did_not_run", "Bandit's code is on the path without its metadata "
                                              "beside it, so this foxy-audit cannot tell its version"), block


def test_unreadable_metadata_before_bandit_never_costs_the_report(tmp_path, capsys, monkeypatch, bandit):
    """R29 · a `foo-1.0.dist-info` whose METADATA is not UTF-8, and a RECORD-only one, before Bandit on the path: they
    are skipped, never taken for Bandit's, and the report is written with the code check run."""
    odd = tmp_path / "odd"
    (odd / "foo-1.0.dist-info").mkdir(parents=True)
    (odd / "foo-1.0.dist-info" / "METADATA").write_bytes(b"Metadata-Version: 2.1\nName: foo\xe9\xff\nVersion: 1.0\n")
    (odd / "bar-1.0.dist-info").mkdir()
    (odd / "bar-1.0.dist-info" / "RECORD").write_text("bar/__init__.py,,\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(odd))
    report = _run(tmp_path, capsys, {"app/a.py": "x = eval('1')\n"})
    assert report["code_check"]["state"] == "ran", report["code_check"]
    assert "SEC-003" in _sec(report)


# ── 11 · L77 (f7-answer-safety.md, Amendment 11, H11): the child writes no file (#767); `_purelib` (c) ──────────
#: H11 (a) · each way a file or folder is written, made, renamed, replaced or removed, as a fake Bandit tries it in the
#: child on a folder the test watches (`D`: `kept`, four bytes; `empty/`; `tree/inner`). The hook refuses each one
#: with PermissionError, and the fake says so on its stderr.
CHANGES = [
    ("open for writing", "open(os.path.join(D, 'new'), 'w').close()"),
    ("open truncating", "open(os.path.join(D, 'kept'), 'wb').close()"),
    ("open for appending", "f = open(os.path.join(D, 'kept'), 'a'); f.write('x'); f.close()"),
    ("open to create", "open(os.path.join(D, 'new'), 'x').close()"),
    ("open to read and write", "f = open(os.path.join(D, 'kept'), 'r+'); f.write('x'); f.close()"),
    ("os.open for writing", "fd = os.open(os.path.join(D, 'kept'), os.O_WRONLY); os.write(fd, b'x'); os.close(fd)"),
    ("os.open to read and write", "fd = os.open(os.path.join(D, 'kept'), os.O_RDWR); os.write(fd, b'x'); os.close(fd)"),
    ("os.open to create", "os.close(os.open(os.path.join(D, 'new'), os.O_RDONLY | os.O_CREAT))"),
    ("os.open truncating", "os.close(os.open(os.path.join(D, 'kept'), os.O_RDONLY | os.O_TRUNC))"),
    ("os.open removing on close", "os.close(os.open(os.path.join(D, 'kept'), os.O_RDONLY | os.O_TEMPORARY))"),
    ("a temporary file", "tempfile.mkstemp(dir=D)"),
    ("a folder", "os.mkdir(os.path.join(D, 'made'))"),
    ("folders", "os.makedirs(os.path.join(D, 'a', 'b'))"),
    ("a temporary folder", "tempfile.mkdtemp(dir=D)"),
    ("a rename", "os.rename(os.path.join(D, 'kept'), os.path.join(D, 'moved'))"),
    ("a replace", "os.replace(os.path.join(D, 'kept'), os.path.join(D, 'empty', 'kept'))"),
    ("a removal", "os.remove(os.path.join(D, 'kept'))"),
    ("an unlink", "os.unlink(os.path.join(D, 'kept'))"),
    ("a folder removed", "os.rmdir(os.path.join(D, 'empty'))"),
    ("a tree removed", "shutil.rmtree(os.path.join(D, 'tree'))"),
    ("a truncate", "os.truncate(os.path.join(D, 'kept'), 0)"),
    ("a hard link", "os.link(os.path.join(D, 'kept'), os.path.join(D, 'linked'))"),
    ("a symbolic link", "os.symlink(os.path.join(D, 'kept'), os.path.join(D, 'linked'))"),
    # rework 1, R5 (Amendment 12): a file's times, mode, owner, flags and extended attributes, and a database opened
    ("a time set", "os.utime(os.path.join(D, 'kept'), (1, 1))"),
    ("a mode set", "os.chmod(os.path.join(D, 'kept'), 0o444)"),
    ("an owner set", "os.chown(os.path.join(D, 'kept'), os.getuid(), os.getgid())"),
    ("flags set", "os.chflags(os.path.join(D, 'kept'), 0)"),
    ("an attribute set", "os.setxattr(os.path.join(D, 'kept'), 'user.foxy', b'1')"),
    ("an attribute removed", "os.removexattr(os.path.join(D, 'kept'), 'user.foxy')"),
    ("a database opened", "import sqlite3; sqlite3.connect(os.path.join(D, 'new.db')).close()"),
]
#: The rows a platform cannot try: the name `os` must have for each.
_NEEDS = {"os.open removing on close": "O_TEMPORARY", "an owner set": "chown", "flags set": "chflags",
          "an attribute set": "setxattr", "an attribute removed": "removexattr"}


def _tree(folder: pathlib.Path) -> dict:
    """Every file and folder under ``folder``: its path, and a file's bytes, mode and modification time (a folder:
    None)."""
    def seen(p):
        return (p.read_bytes(), p.stat().st_mode, p.stat().st_mtime_ns) if p.is_file() else None
    return {str(p.relative_to(folder)): seen(p) for p in sorted(folder.rglob("*"))}


def _watched(tmp_path) -> pathlib.Path:
    folder = tmp_path / "watched"
    (folder / "empty").mkdir(parents=True)
    (folder / "tree").mkdir()
    (folder / "tree" / "inner").write_bytes(b"in")
    (folder / "kept").write_bytes(b"kept")
    return folder


@pytest.mark.parametrize("name, change", CHANGES, ids=[c[0] for c in CHANGES])
def test_the_childs_hook_refuses_every_change_to_a_file_or_folder(tmp_path, capsys, monkeypatch, name, change):
    """H11 (a), #767: the child's audit hook, which refused a socket and a program, also refuses every open for writing,
    creating or truncating, and every file or folder made, renamed, replaced or removed (at 002c50e9 each change is
    made). Reading stays open to it: Bandit reads the files it checks. Rework 1, R5: a file's times, mode, owner, flags
    and extended attributes are refused too, and a database opened, each where this platform has it."""
    if name in _NEEDS and not hasattr(os, _NEEDS[name]):
        pytest.skip(f"this platform's os has no {_NEEDS[name]}")
    watched = _watched(tmp_path)
    before = _tree(watched)
    body = (f"import os, shutil, sys, tempfile\nD = {str(watched)!r}\nsys.stderr.write('fake: ran\\n')\n"
            f"try:\n    {change}\n    sys.stderr.write('fake: done\\n')\n"
            f"except PermissionError:\n    sys.stderr.write('fake: refused\\n')\n"
            f"except OSError as e:\n    sys.stderr.write('fake: ' + type(e).__name__ + '\\n')\n")
    compile(body, "fake", "exec")
    monkeypatch.syspath_prepend(str(_fake_bandit(tmp_path, "1.9.9", body)))
    told = _child_stderr(monkeypatch)
    _run(tmp_path, capsys, {"app/a.py": "x = 1\n"})
    assert told() == ["ran", "refused"], (name, told())
    assert _tree(watched) == before, name


def test_the_childs_hook_still_lets_it_read(tmp_path, capsys, monkeypatch):
    """H11 (a)'s other side, green at 002c50e9 too: a file opened to read is read."""
    watched = _watched(tmp_path)
    body = (f"import os, sys\nD = {str(watched)!r}\n"
            f"sys.stderr.write('fake: ' + open(os.path.join(D, 'kept')).read() + '\\n')\n")
    monkeypatch.syspath_prepend(str(_fake_bandit(tmp_path, "1.9.9", body)))
    told = _child_stderr(monkeypatch)
    _run(tmp_path, capsys, {"app/a.py": "x = 1\n"})
    assert told() == ["kept"], told()


def test_a_code_check_with_the_add_on_writes_nothing_in_the_users_folders(tmp_path, capsys, monkeypatch, bandit):
    """H11 (a), #767: Bandit loads its checks through stevedore, which writes a cache of the entry points it found in
    the user's own cache folder (`%LOCALAPPDATA%\\Python Entry Points` on Windows, `$XDG_CACHE_HOME` or
    `~/.cache/python-entrypoints` on Linux, `~/Library/Caches` on macOS), while the manual says the command writes one
    folder, the report. With those four places pointed at folders this test watches, a code check changes nothing in
    them, and still finds what it finds (at 002c50e9: a new file under `Python Entry Points` on Windows)."""
    watched = {name: tmp_path / "user" / name.lower() for name in ("LOCALAPPDATA", "XDG_CACHE_HOME", "HOME",
                                                                     "USERPROFILE")}
    for name, folder in watched.items():
        folder.mkdir(parents=True)
        monkeypatch.setenv(name, str(folder))
    before = {name: _tree(folder) for name, folder in watched.items()}
    report = _run(tmp_path, capsys, {"app/a.py": "x = eval('1')\n"})
    assert report["code_check"]["state"] == "ran" and "SEC-003" in _sec(report), report["code_check"]
    assert {name: _tree(folder) for name, folder in watched.items()} == before


def test_purelib_is_where_a_venv_puts_its_libraries(tmp_path):
    """H11 (c), test only: `_purelib` takes the scheme a venv uses (`venv` where sysconfig has it, else `posix_prefix`
    or `nt`), never this Python's default, which Debian's Python sets to `posix_local` (`local/lib/.../dist-packages`):
    under WSL's Ubuntu, `test_an_add_on_in_a_venv_made_in_the_projects_root_still_serves` failed on it at 002c50e9
    (on Windows the two schemes agree, so this is red only there)."""
    scheme = "venv" if "venv" in sysconfig.get_scheme_names() else ("nt" if os.name == "nt" else "posix_prefix")
    want = sysconfig.get_paths(scheme, vars={"base": str(tmp_path), "platbase": str(tmp_path),
                                             "installed_base": sys.base_prefix,
                                             "installed_platbase": sys.base_exec_prefix})["purelib"]
    assert _purelib(tmp_path) == want
