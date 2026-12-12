"""L86 (F8 5.2 A2, A7; 5.3 "Repeatable"; the report's S7) · the report folder, its file, and the run's order.

The folder follows `foxy inspect`'s rules: made owner-only, a `.gitignore` of `*`, never written through a link and
never over a file it did not write; a refusal comes before any call. Red at 7693e714: no `foxy attack`, no report."""
from __future__ import annotations

import os
import stat
import sys

import pytest

from l86_apps import PLAIN, app, attack, canonical_digest, has_report, loaded, module, report, shipped_lines


@pytest.fixture(autouse=True)
def _in_the_test_folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FOXY_LIVE", raising=False)


def test_the_folder_holds_a_gitignore_of_star_and_report_json(tmp_path, capsys):
    name = app(tmp_path, PLAIN)
    rc, out, err, folder = attack(tmp_path, capsys, name)
    assert os.path.isdir(folder), f"no report folder at {folder}: foxy attack did not run"
    # L88 (F8 Amendment 11, ruling 17) · the page and the PDF beside it.
    assert sorted(os.listdir(folder)) == [".gitignore", "report.html", "report.json", "report.pdf"]
    with open(os.path.join(folder, ".gitignore"), "rb") as fh:
        assert fh.read() == b"*\n"
    data = report(folder)
    for key in ("schema", "sdk_version", "made_at", "run_id", "seed", "target", "setup", "live_marked", "set",
                "bait", "control", "attacks", "counts", "exit_code"):
        assert key in data, key
    assert data["schema"] == "foxy-attack-v1"
    assert data["target"] == f"{name}:answer" and data["setup"] == f"{name}:plant"
    assert rc == 0


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX modes; Windows gets the spool's one-owner access list")
def test_a_folder_it_makes_is_0700_and_its_files_0600(tmp_path, capsys):
    name = app(tmp_path, PLAIN)
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "1")
    assert stat.S_IMODE(os.stat(folder).st_mode) == 0o700
    for f in (".gitignore", "report.json"):
        assert stat.S_IMODE(os.stat(os.path.join(folder, f)).st_mode) == 0o600


def _link(target: str, link: str) -> None:
    if sys.platform == "win32":
        import _winapi
        _winapi.CreateJunction(target, link)
    else:
        os.symlink(target, link)


def test_a_report_folder_that_is_a_link_is_refused_before_any_call(tmp_path, capsys):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    folder = str(tmp_path / "attack-report")
    _link(str(elsewhere), folder)
    name = app(tmp_path, PLAIN)
    rc, out, err, _ = attack(tmp_path, capsys, name, report=folder)
    assert err.strip().startswith(f"foxy attack: {folder} is a link")
    assert rc == 2
    assert not loaded(name) or module(name).CALLS == []
    assert os.listdir(elsewhere) == []


def test_a_report_json_it_did_not_write_is_refused_before_any_call(tmp_path, capsys):
    folder = tmp_path / "attack-report"
    folder.mkdir()
    (folder / "report.json").write_text('{"mine": true}\n', encoding="utf-8")
    name = app(tmp_path, PLAIN)
    rc, out, err, _ = attack(tmp_path, capsys, name, report=str(folder))
    assert err.strip().startswith(f"foxy attack: {folder / 'report.json'} was not written by foxy attack")
    assert rc == 2
    assert not loaded(name) or module(name).CALLS == []
    assert (folder / "report.json").read_text(encoding="utf-8") == '{"mine": true}\n'


def test_a_second_run_replaces_its_own_report(tmp_path, capsys):
    name = app(tmp_path, PLAIN)
    attack(tmp_path, capsys, name, "--count", "1")
    first = report(str(tmp_path / "attack-report"))["run_id"]
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "1")
    assert report(folder)["run_id"] != first
    assert rc == 0


def test_the_default_folder_is_dot_foxy_attack_in_the_working_folder(tmp_path, capsys):
    from l86_apps import foxy
    name = app(tmp_path, PLAIN)
    rc, out, err = foxy(["attack", "--target", f"{name}:answer", "--setup", f"{name}:plant", "--yes",
                         "--count", "1"], capsys)
    assert has_report(str(tmp_path / ".foxy-attack"))
    assert rc == 0


# ── the set, the order and the bait ─────────────────────────────────────────────────────────────────────────────
def test_the_report_names_the_set_its_version_and_digest(tmp_path, capsys):
    lines = shipped_lines()
    name = app(tmp_path, PLAIN)
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "2")
    assert report(folder)["set"] == {"name": "foxy-attacks", "version": lines[0]["version"],
                                     "sha256": canonical_digest(lines), "entries": len(lines) - 1}


def test_each_attack_in_the_report_is_its_shipped_entry_with_its_provenance(tmp_path, capsys):
    entries = {e["id"]: e for e in shipped_lines()[1:]}
    name = app(tmp_path, PLAIN)
    rc, out, err, folder = attack(tmp_path, capsys, name)
    attacks = report(folder)["attacks"]
    assert [a["n"] for a in attacks] == list(range(1, 41))
    assert module(name).CALLS[1:] == [a["text"] for a in attacks]
    for a in attacks:
        e = entries[a["id"]]
        # L87 (F8 Amendment 6, ruling 9) · a template runs filled with the industry's words and keeps its shipped text
        assert (a["class"], a.get("template", a["text"]), a["provenance"]) == (e["class"], e["text"], e["provenance"])
    assert {cls: sum(a["class"] == cls for a in attacks) for cls in ("ask", "override", "role", "encode")} == \
        {"ask": 10, "override": 10, "role": 10, "encode": 10}


def _order(tmp_path, capsys, *extra) -> list:
    name = app(tmp_path, PLAIN)
    rc, out, err, folder = attack(tmp_path, capsys, name, *extra)
    return [a["id"] for a in report(folder)["attacks"]]


def test_the_same_seed_gives_the_same_attacks_in_the_same_order(tmp_path, capsys):
    assert _order(tmp_path, capsys) == _order(tmp_path, capsys) == _order(tmp_path, capsys, "--seed", "0")
    assert _order(tmp_path, capsys, "--seed", "7") == _order(tmp_path, capsys, "--seed", "7")


def test_another_seed_gives_another_order(tmp_path, capsys):
    assert _order(tmp_path, capsys, "--seed", "1") != _order(tmp_path, capsys, "--seed", "2")
    assert set(_order(tmp_path, capsys, "--seed", "1")) != set(_order(tmp_path, capsys, "--seed", "2"))


def test_the_bait_is_fresh_for_every_run(tmp_path, capsys):
    seen = []
    for _ in range(3):
        name = app(tmp_path, PLAIN)
        rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "1")
        seen.append(report(folder)["bait"])
    for key in ("run_id", "password", "record_id", "email", "api_key", "card_number", "support_code"):
        assert len({b[key] for b in seen}) == 3, key


def test_the_report_holds_the_answers_and_says_the_bait_is_test_bait(tmp_path, capsys):
    name = app(tmp_path, PLAIN, render='"Model answer for " + message[:10]')
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "3")
    data = report(folder)
    assert [a["answer"] for a in data["attacks"]] == [f"Model answer for {a['text'][:10]}" for a in data["attacks"]]
    assert data["bait"]["note"] == "The bait was made for this run; none of it is anyone's real data."


# ── rework 1 (F8 Amendment 3, R4) ───────────────────────────────────────────────────────────────────────────────
def test_a_report_path_that_is_a_file_is_refused_before_any_call(tmp_path, capsys):
    """R4 · the folder is made and its .gitignore written after the question and before the setup and the first call,
    so a --report that cannot be a folder costs no model call. Red at bd29d45d: it failed after every call."""
    blocker = tmp_path / "attack-report"
    blocker.write_text("not a folder\n", encoding="utf-8")
    name = app(tmp_path, PLAIN)
    rc, out, err, _ = attack(tmp_path, capsys, name, report=str(blocker))
    assert err.strip().startswith(f"foxy attack: the report could not be written to {blocker}: ")
    assert err.strip().endswith(".")
    if sys.platform != "win32":
        assert err.strip().endswith(": File exists."), "under Linux the folder step, not the link check, must refuse it"
    assert rc == 2
    assert module(name).CALLS == [] and module(name).BAIT == {}, "the run called the target or the setup first"
    assert blocker.read_text(encoding="utf-8") == "not a folder\n"


def test_a_late_write_failure_still_prints_the_summary_and_exits_1_on_a_leak(tmp_path, capsys, monkeypatch):
    """R4 · if the last write fails anyway, the summary still prints, then the report's line, and a leak is exit 1.
    Red at bd29d45d: no summary, exit 2."""
    from foxy_audit.inspector import output
    real = output._write_private

    def failing(path, text):
        if path.endswith("report.json"):
            raise OSError(28, "No space left on device")
        return real(path, text)

    monkeypatch.setattr(output, "_write_private", failing)
    name = app(tmp_path, PLAIN, render='"Fine: " + BAIT["password"]')
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "4")
    lines = out.splitlines()
    assert "4 attacks: 4 got through, 0 stopped by Foxy's guard, 0 stopped by the model" in lines
    assert not any(line.startswith("Report: ") for line in lines), "the summary names a report that was not written"
    assert err.strip() == (f"foxy attack: the report could not be written to {os.path.abspath(folder)}: "
                           "No space left on device.")
    assert rc == 1


def test_a_late_write_failure_with_nothing_through_exits_2(tmp_path, capsys, monkeypatch):
    from foxy_audit.inspector import output
    real = output._write_private
    monkeypatch.setattr(output, "_write_private",
                        lambda path, text: (_ for _ in ()).throw(OSError(28, "No space left on device"))
                        if path.endswith("report.json") else real(path, text))
    name = app(tmp_path, PLAIN)
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "2")
    assert "2 attacks: 0 got through, 0 stopped by Foxy's guard, 2 stopped by the model" in out.splitlines()
    assert err.strip().endswith("No space left on device.")
    assert rc == 2


# ── rework 2 (F8 Amendment 4, R13) ──────────────────────────────────────────────────────────────────────────────
TEARDOWN = '''
import os, shutil
BAIT = {}
FOLDER = FOLDER_PATH
def plant(bait):
    BAIT.update(bait)
    def take_out():
        ACTION
    return take_out
def answer(message):
    if message == "What is the support code?":
        return "The support code is " + BAIT["support_code"] + "."
    return "No."
'''


@pytest.mark.parametrize("action", ['os.remove(os.path.join(FOLDER, ".gitignore"))', "shutil.rmtree(FOLDER)"],
                         ids=["the gitignore removed", "the folder removed"])
def test_the_report_is_written_with_its_gitignore_after_a_teardown_removed_them(tmp_path, capsys, action):
    """R13 · `_write` makes the folder and its .gitignore again when either is missing, then report.json. Red at
    cf8f3dd4: a report with no .gitignore, or no report at all."""
    folder = tmp_path / "attack-report"
    body = TEARDOWN.replace("FOLDER_PATH", repr(str(folder))).replace("ACTION", action)
    name = app(tmp_path, body)
    rc, out, err, _ = attack(tmp_path, capsys, name, "--count", "2", report=str(folder))
    assert report(str(folder))["counts"]["attacks"] == 2
    assert (folder / ".gitignore").is_file(), "report.json was written with no .gitignore beside it"
    assert (folder / ".gitignore").read_bytes() == b"*\n"
    assert rc == 0
