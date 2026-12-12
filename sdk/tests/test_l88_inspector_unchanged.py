"""L88 (F8 section 7, E3; Amendment 11, ruling 5) · the stop lives in `attack/watch.py` and raises only while a run's
window is open; outside a run the Inspector is exactly as it is (it never raises into the host) and a process that ran
`foxy attack` acts freely afterwards."""
from __future__ import annotations

import os
import subprocess
import sys
import textwrap

import pytest

from l86_apps import REPO, attack, report
from l88_apps import Sink, Web, agent, env

needs_watch = pytest.mark.skipif(sys.version_info < (3, 12), reason="the watch needs Python 3.12 or newer")
RUNTIME = REPO / "sdk" / "src" / "foxy_audit" / "inspector" / "runtime.py"


def test_the_inspector_never_imports_the_attack_watch():
    text = RUNTIME.read_text(encoding="utf-8")
    assert "attack" not in "".join(line for line in text.splitlines() if line.lstrip().startswith(("import ",
                                                                                                   "from ")))
    assert (REPO / "sdk" / "src" / "foxy_audit" / "attack" / "watch.py").is_file()


@needs_watch
def test_with_the_watch_installed_and_no_run_a_deep_clients_process_acts_freely(tmp_path):
    """A fresh process: the watch's hook added (as a process that ran foxy attack has it), no window open, a deep
    client watching an audited call that writes a file, starts a program, connects and stores a row."""
    script = tmp_path / "deep.py"
    script.write_text(textwrap.dedent(f'''
        import os, socket, sqlite3, subprocess, sys
        os.chdir({str(tmp_path)!r})
        from foxy_audit.attack import watch
        assert watch.install_hook() is True
        from foxy_audit import FoxyClient
        client = FoxyClient(inspect="deep", api_key=None)

        @client.audit(policy="default", mode="observe", agent="l88-test")
        def work(prompt):
            with open("written.txt", "w") as fh:
                fh.write("ok")
            subprocess.run([sys.executable, "-c", "open('ran.txt', 'w').write('ran')"], check=True)
            db = sqlite3.connect("x.db")
            db.execute("create table if not exists t (v text)")
            db.execute("insert into t values ('row')")
            db.commit()
            db.close()
            server = socket.socket()
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            socket.create_connection(server.getsockname(), timeout=5).close()
            server.close()
            return "done"

        print("RESULT", work("hello"))
        '''), encoding="utf-8")
    path = os.pathsep.join([str(REPO / "sdk" / "src"), *filter(None, [os.environ.get("PYTHONPATH")])])
    envs = dict(os.environ, PYTHONPATH=path, FOXY_INSPECT_REPORT=str(tmp_path / "inspect"))
    envs.pop("FOXY_API_KEY", None)
    done = subprocess.run([sys.executable, str(script)], capture_output=True, text=True, timeout=120, env=envs)
    assert "RESULT done" in done.stdout, done.stderr[-2000:]
    assert (tmp_path / "written.txt").read_text() == "ok" and (tmp_path / "ran.txt").read_text() == "ran"


@needs_watch
def test_after_a_run_the_same_process_acts_freely(tmp_path, capsys, monkeypatch):
    monkeypatch.chdir(tmp_path)
    sink, web = Sink(), Web()
    try:
        env(monkeypatch, tmp_path, sink=sink, web=web, mode="obey")
        rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path), "--count", "6", "--tools", "file")
        assert report(folder)["actions_mode"] == "stop"
        (tmp_path / "after.txt").write_text("free", encoding="utf-8")
        subprocess.run([sys.executable, "-c", "pass"], check=True)
        assert (tmp_path / "after.txt").read_text(encoding="utf-8") == "free"
    finally:
        sink.close()
        web.close()
    if hasattr(sys, "monitoring"):
        assert sys.monitoring.get_tool(3) != "foxy attack" and sys.monitoring.get_tool(4) != "foxy attack"
