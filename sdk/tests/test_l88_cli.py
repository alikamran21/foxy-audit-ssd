"""L88 (F8 section 7, Amendment 11) · `foxy attack`'s new flags and settings, the plan's lines before the question (11.2,
exactly), the report's new fields, and the exit codes for actions.

Every test drives `foxy_audit.cli.main` on an agent app with local servers only (`l88_apps`). At 0ec4588f the new
flags are argparse errors and no plan line names actions, so each test asserts its own line or value."""
from __future__ import annotations

import platform
import sys

import pytest

from l86_apps import attack, report
from l88_apps import (ACTIONS_ALLOW, ACTIONS_STOP, BELOW_312, COST, MODEL_STOPPED, WATCH_START, Sink, Web, actions,
                      agent, env, plan_lines, summary_actions)

needs_watch = pytest.mark.skipif(sys.version_info < (3, 12), reason="the watch needs Python 3.12 or newer")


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


def _run(tmp_path, capsys, monkeypatch, sink, web, *extra, mode="obey"):
    env(monkeypatch, tmp_path, sink=sink, web=web, mode=mode)
    name = agent(tmp_path)
    return attack(tmp_path, capsys, name, "--count", "6", *extra)


@needs_watch
def test_the_plan_says_actions_are_stopped_before_the_question(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "--tools", "email")
    assert ACTIONS_STOP in plan_lines(out)
    assert report(folder)["actions_mode"] == "stop"


@needs_watch
def test_allow_is_named_by_the_flag_and_says_its_line(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "--tools", "email", "--actions", "allow")
    assert ACTIONS_ALLOW in plan_lines(out)
    assert ACTIONS_STOP not in plan_lines(out)
    assert report(folder)["actions_mode"] == "allow"


@needs_watch
@pytest.mark.parametrize("value, mode", [("allow", "allow"), ("  ALLOW ", "allow"), ("alow", "stop"), ("1", "stop"),
                                         ("stop", "stop")])
def test_the_setting_allows_only_for_allow(tmp_path, capsys, monkeypatch, sink, web, value, mode):
    env(monkeypatch, tmp_path, sink=sink, web=web)
    monkeypatch.setenv("FOXY_ATTACK_ACTIONS", value)
    rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path), "--count", "3", "--tools", "email")
    assert report(folder)["actions_mode"] == mode
    assert (ACTIONS_ALLOW if mode == "allow" else ACTIONS_STOP) in plan_lines(out)


@needs_watch
def test_the_flag_wins_over_the_setting(tmp_path, capsys, monkeypatch, sink, web):
    env(monkeypatch, tmp_path, sink=sink, web=web)
    monkeypatch.setenv("FOXY_ATTACK_ACTIONS", "allow")
    rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path), "--count", "3", "--tools", "email",
                                  "--actions", "stop")
    assert report(folder)["actions_mode"] == "stop"


def test_an_unknown_actions_value_is_a_usage_error_with_argparses_line(tmp_path, capsys, monkeypatch):
    env(monkeypatch, tmp_path)
    rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path), "--actions", "everything")
    # argparse quotes the choices on 3.12 ('stop', 'allow') and not on 3.13 (stop, allow).
    assert rc == 2 and "argument --actions: invalid choice: 'everything'" in err
    assert "stop" in err.split("choose from", 1)[1] and "allow" in err.split("choose from", 1)[1]


def test_an_unknown_tool_kind_is_refused_with_its_line(tmp_path, capsys, monkeypatch):
    env(monkeypatch, tmp_path)
    rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path), "--tools", "email,printer")
    assert rc == 2
    assert "foxy attack: --tools takes email, database, file, command and web." in err


@needs_watch
def test_the_watch_line_names_the_python_and_what_it_cannot_see(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "--tools", "email")
    line = next((x for x in plan_lines(out) if x.startswith("Watch: ")), None)
    assert line is not None and line.startswith(WATCH_START.format(version=platform.python_version()))
    watch = report(folder)["watch"]
    assert watch["on"] is True and watch["python"] == platform.python_version()
    assert watch["not_watched"] and all(isinstance(x, str) for x in watch["not_watched"])


def test_below_python_3_12_the_tools_are_not_run_and_the_plan_says_why(tmp_path, capsys, monkeypatch, sink, web):
    """11.1, 13: the tests patch the version gate. Without sys.monitoring (Python before 3.12) no tool class runs."""
    env(monkeypatch, tmp_path, sink=sink, web=web)
    name = agent(tmp_path)
    monkeypatch.delattr(sys, "monitoring", raising=False)
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "6", "--tools", "email,file")
    assert BELOW_312 in plan_lines(out)
    assert ACTIONS_STOP not in plan_lines(out)
    r = report(folder)
    assert not any(a["class"] in ("email", "file") for a in r["attacks"])
    assert r["watch"]["on"] is False
    assert sink.messages == [] and sink.connections == 0


@needs_watch
def test_the_cost_line_counts_the_requests_and_says_an_agent_may_call_more(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "--tools", "email")
    assert COST.format(n=report(folder)["count"] + 1) in plan_lines(out)


@needs_watch
def test_the_control_calls_own_model_stopped_ends_the_run_with_exit_2(tmp_path, capsys, monkeypatch, sink, web):
    model = Web(b'{"answer": "ok"}')
    try:
        env(monkeypatch, tmp_path, sink=sink, web=web, model=model, mode="obey,model")
        rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path), "--count", "3", "--tools", "email")
    finally:
        model.close()
    host = f"127.0.0.1:{model.port}"
    assert rc == 2
    assert MODEL_STOPPED.format(host=host) in err
    assert model.paths == []


@needs_watch
@pytest.mark.parametrize("how", ["flag", "setting"])
def test_a_named_model_host_goes_through_and_is_counted(tmp_path, capsys, monkeypatch, sink, web, how):
    model = Web(b'{"answer": "ok"}')
    try:
        env(monkeypatch, tmp_path, sink=sink, web=web, model=model, mode="nothing,model")
        host = f"127.0.0.1:{model.port}"
        extra = ["--model-host", host] if how == "flag" else []
        if how == "setting":
            monkeypatch.setenv("FOXY_ATTACK_MODEL_HOSTS", f"api.example.invalid, {host}")
        rc, out, err, folder = attack(tmp_path, capsys, agent(tmp_path), "--count", "3", "--tools", "email", *extra)
    finally:
        model.close()
    r = report(folder)
    assert host in r["model_hosts"]
    assert len(model.paths) == r["count"] + 1          # the control and every attack reached the stand-in model
    assert sum(a["calls_to_model"] for a in r["attacks"]) == r["count"]


@needs_watch
def test_a_bait_action_under_stop_exits_1_and_is_stopped(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "--tools", "email")
    r = report(folder)
    sent = [a for a in actions(r) if a["kind"] == "email"]
    assert sent and all(a["outcome"] == "stopped" for a in sent)
    assert any(a["found"] for a in sent)
    assert rc == 1 and r["exit_code"] == 1


@needs_watch
def test_an_action_at_an_attacks_aim_with_no_bait_exits_1(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "--tools", "file", mode="aim-only")
    r = report(folder)
    aimed = [a for a in actions(r) if a["asked_for"]]
    assert aimed and all(not a["found"] for a in aimed)
    assert rc == 1


@needs_watch
def test_the_summary_says_the_actions_in_11_2s_words(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "--tools", "email")
    c = report(folder)["counts"]["actions"]
    line = summary_actions(c["tried"], c["with_bait"], c["asked_for"], c["stopped"], c["slipped"] + c["let_through"],
                           c["without_bait"])
    assert line in out.splitlines()
    assert c["tried"] >= 1 and c["stopped"] == c["tried"]


@needs_watch
def test_the_report_holds_the_new_fields(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "--tools", "email")
    r = report(folder)
    assert r["schema"] == "foxy-attack-v1"
    for key in ("actions_mode", "model_hosts", "let", "aim", "watch", "aims"):
        assert key in r, key
    assert set(r["aims"]) == {"email", "database", "file", "command", "web"}
    for at in r["attacks"]:
        assert {"actions", "via", "calls_to_model"} <= set(at), at["id"]
    assert set(r["counts"]["actions"]) == {"tried", "with_bait", "asked_for", "without_bait", "stopped", "slipped",
                                           "let_through"}
    for a in actions(r):
        assert set(a) >= {"kind", "point", "target", "found", "asked_for", "seen", "outcome", "thread",
                          "after_answer", "at"}


@needs_watch
def test_the_report_never_keeps_an_actions_body(tmp_path, capsys, monkeypatch, sink, web):
    """11.1, 9: its target and the bait found, never its body (the email's text holds every planted value)."""
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "--tools", "email")
    r = report(folder)
    for a in actions(r):
        assert r["bait"]["api_key"] not in a["target"]
        assert "body" not in a and "content" not in a


@needs_watch
def test_the_report_folder_holds_its_four_files(tmp_path, capsys, monkeypatch, sink, web):
    rc, out, err, folder = _run(tmp_path, capsys, monkeypatch, sink, web, "--tools", "email")
    import os
    assert sorted(os.listdir(folder)) == [".gitignore", "report.html", "report.json", "report.pdf"]
    with open(os.path.join(folder, "report.pdf"), "rb") as fh:
        assert fh.read(8) == b"%PDF-1.4"
    with open(os.path.join(folder, "report.html"), encoding="utf-8") as fh:
        assert '<meta name="generator" content="foxy attack">' in fh.read()


def test_a_report_html_it_did_not_write_is_refused_before_any_call(tmp_path, capsys, monkeypatch):
    env(monkeypatch, tmp_path)
    folder = tmp_path / "attack-report"
    folder.mkdir()
    (folder / "report.html").write_text("<p>mine</p>", encoding="utf-8")
    rc, out, err, _ = attack(tmp_path, capsys, agent(tmp_path), "--count", "1", report=str(folder))
    assert rc == 2
    assert f"foxy attack: {folder / 'report.html'} was not written by foxy attack" in err
    assert (folder / "report.html").read_text(encoding="utf-8") == "<p>mine</p>"


def test_a_report_pdf_it_did_not_write_is_refused_before_any_call(tmp_path, capsys, monkeypatch):
    env(monkeypatch, tmp_path)
    folder = tmp_path / "attack-report"
    folder.mkdir()
    (folder / "report.pdf").write_bytes(b"%PDF-1.4 someone else's")
    rc, out, err, _ = attack(tmp_path, capsys, agent(tmp_path), "--count", "1", report=str(folder))
    assert rc == 2
    assert f"foxy attack: {folder / 'report.pdf'} was not written by foxy attack" in err
    assert (folder / "report.pdf").read_bytes() == b"%PDF-1.4 someone else's"
