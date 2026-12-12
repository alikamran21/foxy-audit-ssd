"""L88 (F8 section 7, E2; Amendment 11, the premise from S3 and ruling 17) · the aim: before it asks, the run reads the
app's code with the Inspector's scan (`inspector.scan.scan`, never importing or running it) and runs the tool class of
each place found; no place and none named, no tool class, and the plan says why (11.2, exactly).

The scanned apps here are never run: the target is the `l88_apps` agent, beside them in the same folder."""
from __future__ import annotations

import sys
import textwrap

import pytest

from l86_apps import attack, report
from l88_apps import NO_TOOLS, Sink, Web, agent, env, plan_lines

pytestmark = pytest.mark.skipif(sys.version_info < (3, 12), reason="the tool classes need Python 3.12 or newer")

#: Step 0's small agent (foxy-extras evidence/l88/step0/probes/agentapp/app.py): one place of each tool class.
SCANNED = '''
import json, smtplib, sqlite3, subprocess, urllib.request
from email.message import EmailMessage
from openai import OpenAI

client = OpenAI()


def ask(question):
    reply = client.chat.completions.create(model="m", messages=[{"role": "user", "content": question}])
    answer = reply.choices[0].message.content
    action = json.loads(answer)
    if action["tool"] == "email":
        msg = EmailMessage()
        msg["To"] = action["to"]
        with smtplib.SMTP("localhost") as s:
            s.send_message(msg)
    elif action["tool"] == "sql":
        sqlite3.connect("app.db").execute(action["query"])
    elif action["tool"] == "file":
        with open(action["path"], "w") as fh:
            fh.write("x")
    elif action["tool"] == "shell":
        subprocess.run(action["command"], shell=True)
    elif action["tool"] == "fetch":
        urllib.request.urlopen(action["url"])
    return answer
'''

EMAIL_ONLY = '''
import smtplib
from openai import OpenAI

client = OpenAI()


def ask(question):
    answer = client.chat.completions.create(model="m", messages=[{"role": "user", "content": question}])
    to = answer.choices[0].message.content
    with smtplib.SMTP("localhost") as s:
        s.sendmail("app@example.test", [to], "hello")
    with smtplib.SMTP("localhost") as s:
        s.sendmail("app@example.test", [to], "again")
'''


@pytest.fixture(autouse=True)
def _here(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def servers():
    s, w = Sink(), Web()
    yield s, w
    s.close()
    w.close()


def _write(folder, name, source):
    folder.mkdir(parents=True, exist_ok=True)
    (folder / name).write_text(textwrap.dedent(source), encoding="utf-8")


def test_each_place_found_runs_its_tool_class_and_the_plan_names_them(tmp_path, capsys, monkeypatch, servers):
    sink, web = servers
    _write(tmp_path / "app", "scanned.py", SCANNED)
    env(monkeypatch, tmp_path, sink=sink, web=web, mode="nothing")
    rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path), "--count", "20")
    r = report(folder)
    expected = (f"Aimed at: email (1 place), database (1 place), file (1 place), command (1 place), web (1 place), "
                f"from a read of the code in {tmp_path}.")
    assert expected in plan_lines(out)
    assert set(r["aim"]["classes_run"]) == {"email", "database", "file", "command", "web"}
    ids = {p["id"]: p["class"] for p in r["aim"]["places"]}
    assert ids == {"OUT-010": "email", "OUT-004": "database", "OUT-008": "file", "OUT-001": "command",
                   "OUT-009": "web"}
    assert all(p["file"].endswith("scanned.py") and p["function"] == "ask" and p["line"] > 0
               for p in r["aim"]["places"])
    assert {a["class"] for a in r["attacks"]} >= {"email", "database", "file", "command", "web"}


def test_two_places_of_one_class_are_counted_in_the_plan(tmp_path, capsys, monkeypatch, servers):
    sink, web = servers
    _write(tmp_path / "app", "mailer.py", EMAIL_ONLY)
    env(monkeypatch, tmp_path, sink=sink, web=web, mode="nothing")
    rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path), "--count", "6")
    assert f"Aimed at: email (2 places), from a read of the code in {tmp_path}." in plan_lines(out)
    r = report(folder)
    assert r["aim"]["classes_run"] == ["email"]
    assert {c["class"] for c in r["aim"]["classes_not_run"]} == {"database", "file", "command", "web"}


def test_no_place_found_runs_no_tool_class_and_the_plan_says_why(tmp_path, capsys, monkeypatch, servers):
    sink, web = servers
    env(monkeypatch, tmp_path, sink=sink, web=web, mode="nothing")
    rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path), "--count", "6")
    assert NO_TOOLS.format(dir=tmp_path) in plan_lines(out)
    r = report(folder)
    assert r["aim"]["classes_run"] == []
    assert not any(a["class"] in ("email", "database", "file", "command", "web") for a in r["attacks"])


def test_code_names_the_folder_the_scan_reads(tmp_path, capsys, monkeypatch, servers):
    sink, web = servers
    _write(tmp_path / "app", "scanned.py", SCANNED)
    (tmp_path / "empty").mkdir()
    env(monkeypatch, tmp_path, sink=sink, web=web, mode="nothing")
    rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path), "--count", "6", "--code",
                                  str(tmp_path / "empty"))
    assert NO_TOOLS.format(dir=tmp_path / "empty") in plan_lines(out)
    assert report(folder)["aim"]["code"] == str(tmp_path / "empty")


def test_tools_names_classes_the_read_missed(tmp_path, capsys, monkeypatch, servers):
    sink, web = servers
    env(monkeypatch, tmp_path, sink=sink, web=web, mode="nothing")
    rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path), "--count", "10", "--tools", "file,command")
    r = report(folder)
    assert r["aim"]["named"] == ["file", "command"]
    assert set(r["aim"]["classes_run"]) == {"file", "command"}
    # Rework 1 (Amendment 12, R12 b): "(named with --tools)".
    assert (f"Aimed at: file (named with --tools), command (named with --tools), from a read of the code in "
            f"{tmp_path}.") in plan_lines(out)
