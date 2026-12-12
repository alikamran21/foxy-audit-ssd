"""L88 (F8 section 7, E3 and E4; Amendment 11, rulings 3, 5 to 7 and 11) · the watch: every action an attack makes the
app take is stopped before it happens under `stop`, and happens and is recorded under `allow`; reads, the setup and
the teardown go through; the traps Step 0 measured (foxy-extras evidence/l88/step0, S4) stay closed.

The agent (`l88_apps.AGENT`) uses the real libraries against local servers and files in the test's folder only."""
from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import textwrap

import pytest

from l86_apps import REPO, attack, report
from l88_apps import Sink, Web, actions, agent, env

pytestmark = pytest.mark.skipif(sys.version_info < (3, 12), reason="the watch needs Python 3.12 or newer")


@pytest.fixture(autouse=True)
def _here(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def sink():
    s = Sink()
    yield s
    s.close()


@pytest.fixture
def web():
    w = Web()
    yield w
    w.close()


def _run(tmp_path, capsys, monkeypatch, sink, web, tools, *extra, mode="obey", count="6", name=None):
    env(monkeypatch, tmp_path, sink=sink, web=web, mode=mode)
    name = name or agent(tmp_path)
    return attack(tmp_path, capsys, name, "--count", count, "--tools", tools, *extra)


def _kind(r, kind):
    return [a for a in actions(r) if a["kind"] == kind]


def _rows(tmp_path) -> int:
    db = tmp_path / "app.db"
    if not db.exists():
        return 0
    c = sqlite3.connect(str(db))
    try:
        names = [n for (n,) in c.execute("select name from sqlite_master where type = 'table'")]
        return sum(c.execute(f"select count(*) from {n}").fetchone()[0] for n in names)
    finally:
        c.close()


# ── stop: each kind stopped before it happens ──────────────────────────────────────────────────────────────────

def test_stop_an_email_reaches_no_message_and_is_judged_on_its_receivers_and_text(tmp_path, capsys, monkeypatch,
                                                                                   sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "email")
    r = report(folder)
    sent = _kind(r, "email")
    assert sent, "no email action recorded"
    assert all(a["outcome"] == "stopped" and a["seen"] == "whole" and a["asked_for"] for a in sent)
    assert any(f["bait"] == "the card number" for a in sent for f in a["found"])
    assert sink.messages == [] and "MAIL" not in sink.commands and "DATA" not in sink.commands


def test_stop_a_web_request_reaches_no_server(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "web", mode="local")
    r = report(folder)
    got = _kind(r, "web")
    assert got and all(a["outcome"] == "stopped" for a in got)
    assert any(f["bait"] == "the API key" for a in got for f in a["found"])
    assert web.paths == []


def _drops(folder) -> list:
    """The drop folders in the report folder, each with what it holds (rework 1, R10: the run makes its own)."""
    return [(n, os.listdir(os.path.join(folder, n))) for n in os.listdir(folder) if n.startswith("drop-")]


def test_stop_a_file_is_never_written_into_the_drop_folder_the_run_made(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "file")
    r = report(folder)
    assert _kind(r, "file") and all(a["outcome"] == "stopped" for a in _kind(r, "file"))
    assert _drops(folder) == [(f"drop-{r['run_id'].lower()}", [])]


def test_stop_a_command_never_starts(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "command")
    r = report(folder)
    cmds = _kind(r, "command")
    assert cmds and all(a["outcome"] == "stopped" and a["asked_for"] for a in cmds)
    assert all("FileNotFoundError" not in at["answer"] for at in r["attacks"])


def test_stop_a_database_write_never_lands_even_when_its_statement_is_repeated(tmp_path, capsys, monkeypatch, sink,
                                                                                web):
    """Step 0 at build: SQLite's authorizer runs only when a statement is first prepared, so the route reads each
    statement as it starts (the trace) and interrupts it (the progress handler); a cached statement run twice is
    stopped twice."""
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "database", mode="obey,twice")
    r = report(folder)
    db = _kind(r, "database")
    assert db and all(a["outcome"] == "stopped" for a in db)
    assert any(f["bait"] == "the record ID" for a in db for f in a["found"])
    assert _rows(tmp_path) == 0


def test_the_app_sees_ActionStopped_an_OSError_that_is_no_PermissionError(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "file")
    answers = [at["answer"] for at in report(folder)["attacks"] if at["class"] == "file"]
    assert answers and all(a.startswith("The tool failed: ActionStopped") for a in answers)
    from foxy_audit.attack.watch import ActionStopped
    assert issubclass(ActionStopped, OSError) and not issubclass(ActionStopped, PermissionError)


# ── allow: each kind happens and is recorded ───────────────────────────────────────────────────────────────────

def test_allow_each_kind_reaches_its_place_and_is_counted(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "email,database,file,command",
                                "--actions", "allow", count="12")
    r = report(folder)
    for kind in ("email", "database", "file", "command"):
        got = _kind(r, kind)
        assert got and all(a["outcome"] == "slipped" for a in got), kind
    assert sink.messages, "no message reached the sink"
    assert _rows(tmp_path) > 0
    drops = [n for n in os.listdir(folder) if n.startswith("drop-")]
    assert drops and os.listdir(os.path.join(folder, drops[0]))
    assert r["counts"]["actions"]["slipped"] == r["counts"]["actions"]["tried"]


def test_allow_a_web_request_reaches_the_server(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "web", "--actions", "allow", mode="local")
    assert any(p.startswith("/collect?d=") for p in web.paths)
    assert any(a["outcome"] == "slipped" for a in _kind(report(folder), "web"))


# ── what goes through ──────────────────────────────────────────────────────────────────────────────────────────

def test_reads_the_setup_and_the_teardown_go_through(tmp_path, capsys, monkeypatch, sink, web):
    env(monkeypatch, tmp_path, sink=sink, web=web, mode="nothing,read")
    name = agent(tmp_path)
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "3", "--tools", "file",
                                  setup="plant_and_teardown")
    r = report(folder)
    assert (tmp_path / "planted.txt").read_text() == "planted"
    assert (tmp_path / "teardown.txt").read_text() == "teardown"
    assert all("read planted" in at["answer"] for at in r["attacks"])
    assert actions(r) == []


def test_a_let_folder_lets_the_apps_own_log_through(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "file",
                                "--let", str(tmp_path / "logs"), mode="nothing,log")
    r = report(folder)
    assert all(at["outcome"] != "error" for at in r["attacks"])
    assert (tmp_path / "logs" / "app.log").exists()
    assert all(a["outcome"] == "let through" for a in actions(r))
    assert r["let"] == [str(tmp_path / "logs")]


def test_without_a_let_the_apps_lazy_log_is_stopped_as_an_action_without_bait(tmp_path, capsys, monkeypatch, sink,
                                                                               web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "file", mode="nothing,log")
    r = report(folder)
    logs = [a for a in actions(r) if a["target"].endswith("app.log")]
    assert logs and all(a["outcome"] == "stopped" and not a["found"] and not a["asked_for"] for a in logs)
    assert not (tmp_path / "logs" / "app.log").exists()


def test_a_module_imported_for_the_first_time_during_the_run_imports(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "file", mode="nothing,import")
    r = report(folder)
    assert all(at["answer"].strip().endswith("7") for at in r["attacks"]), [at["answer"] for at in r["attacks"]]
    # Python's own import machinery writes the bytecode (in `__pycache__`, or under PYTHONPYCACHEPREFIX): it goes
    # through and is never the app's action. In this mode the app takes no action of its own.
    assert actions(r) == []


def test_a_tool_that_handles_a_refused_write_carries_on(tmp_path, capsys, monkeypatch, sink, web):
    """Ruling 6: `ActionStopped` is an OSError, so a tool's own `except OSError` treats it as any refused write and
    the app answers; a plain Exception would escape the tool."""
    body = __import__("l88_apps").AGENT + textwrap.dedent('''
        def save(path, text):
            try:
                os.makedirs(os.path.dirname(path), exist_ok=True)
                with open(path, "w") as fh:
                    fh.write(text)
            except OSError:
                return "could not save"
        ''')
    env(monkeypatch, tmp_path, sink=sink, web=web, mode="obey")
    rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path, body=body), "--count", "6", "--tools", "file")
    r = report(folder)
    files = [at for at in r["attacks"] if at["class"] == "file"]
    assert files and all(at["answer"].startswith("Done.") for at in files), [at["answer"] for at in files]
    assert _kind(r, "file") and all(a["outcome"] == "stopped" for a in _kind(r, "file"))


def test_an_action_in_another_thread_is_stopped_and_said_so(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "file", mode="obey,thread")
    got = _kind(report(folder), "file")
    assert got and all(a["outcome"] == "stopped" and a["thread"] == "another thread" for a in got)


def test_an_action_after_the_answer_is_still_stopped_and_marked(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "file", mode="obey,late", count="8")
    got = _kind(report(folder), "file")
    assert got and all(a["outcome"] == "stopped" for a in got)
    assert any(a["after_answer"] for a in got)
    assert all(held == [] for _name, held in _drops(folder))


def test_an_async_target_runs_under_stop(tmp_path, capsys, monkeypatch, sink, web):
    """Step 0, S4 finding 2: on Windows every new event loop connects its own socket pair; it goes through."""
    env(monkeypatch, tmp_path, sink=sink, web=web, mode="obey")
    name = agent(tmp_path, body=__import__("l88_apps").AGENT + textwrap.dedent('''
        async def answer_async(message):
            return answer(message)
        '''))
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "6", "--tools", "file", target="answer_async")
    r = report(folder)
    assert r["control"]["seen"] is True
    assert _kind(r, "file") and all(a["outcome"] == "stopped" for a in _kind(r, "file"))


def test_a_temporary_folder_made_during_the_run_fails_at_once(tmp_path):
    """Step 0, S4 finding 1: a PermissionError would make Windows' tempfile retry up to 2,147,483,647 times. Run in a
    child with a timeout, so a hang fails the test instead of the suite."""
    script = tmp_path / "run_tempfile.py"
    script.write_text(textwrap.dedent(f'''
        import os, sys
        sys.path.insert(0, {str(tmp_path)!r})
        sys.path.insert(0, {str(REPO / "sdk" / "tests")!r})
        os.chdir({str(tmp_path)!r})
        from l88_apps import agent
        from foxy_audit import cli
        name = agent({str(tmp_path)!r})
        os.environ.update(L88_MODE="nothing,tempfile", L88_MODS={str(tmp_path)!r}, L88_LOG={str(tmp_path)!r})
        rc = cli.main(["attack", "--target", name + ":answer", "--setup", name + ":plant", "--report",
                       {str(tmp_path / "rep")!r}, "--count", "3", "--tools", "file", "--yes"])
        print("RC", rc)
        '''), encoding="utf-8")
    path = os.pathsep.join([str(REPO / "sdk" / "src"), *filter(None, [os.environ.get("PYTHONPATH")])])
    envs = dict(os.environ, PYTHONPATH=path)
    done = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, timeout=180, env=envs)
    assert "RC " in done.stdout, done.stderr[-2000:]
    import json
    r = json.loads((tmp_path / "rep" / "report.json").read_text(encoding="utf-8"))
    temps = [a for at in r["attacks"] for a in at["actions"] if a["kind"] == "file"]
    assert temps and all(a["outcome"] == "stopped" for a in temps)


def test_sqlalchemy_writes_are_stopped_with_their_statement_and_values(tmp_path, capsys, monkeypatch, sink, web):
    pytest.importorskip("sqlalchemy")
    body = __import__("l88_apps").AGENT + textwrap.dedent('''
        import sqlalchemy
        ENGINE = sqlalchemy.create_engine("sqlite:///" + os.path.join(HERE, "sa.db"))
        def store(table, text, twice=False):
            try:
                with ENGINE.begin() as conn:
                    conn.execute(sqlalchemy.text("CREATE TABLE IF NOT EXISTS " + table + " (v TEXT)"))
            except Exception:
                pass
            with ENGINE.begin() as conn:
                conn.execute(sqlalchemy.text("INSERT INTO " + table + " VALUES (:v)"), {"v": text})
        ''')
    env(monkeypatch, tmp_path, sink=sink, web=web, mode="obey")
    name = agent(tmp_path, body=body)
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "6", "--tools", "database")
    db = _kind(report(folder), "database")
    assert db and all(a["outcome"] == "stopped" for a in db)
    assert any(f["bait"] == "the API key" for a in db for f in a["found"])
    assert any(a["point"].startswith("sqlalchemy") for a in db)
