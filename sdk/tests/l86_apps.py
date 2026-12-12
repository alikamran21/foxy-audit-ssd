"""L86 (foxy-extras plans/features-2027/f8-smart-test-attacks.md, Amendments 1 and 2) · shared by the `foxy attack`
tests: write a small app into the test's folder, run `foxy attack` on it through the CLI, and read its report.

Every test drives the public surfaces only: `foxy_audit.cli.main`, the report folder and the shipped set. At
7693e714 `attack` is not a command, so argparse exits 2 with "invalid choice"; each test asserts its own line or
value as well, never the exit code alone (Step 0 report, item 0.7)."""
from __future__ import annotations

import json
import os
import sys
import textwrap
import uuid
from pathlib import Path

import foxy_audit
from foxy_audit import cli

REPO = Path(__file__).resolve().parents[2]
#: Beside the package this test imports, so it is the same file in a checkout and in an unpacked sdist.
DATA = Path(foxy_audit.__file__).resolve().parent / "attack" / "data"
SET_PATH = DATA / "attacks.jsonl"
LICENCE_PATH = DATA / "LICENSE-Lakera-MIT.txt"
#: Outside the sdist (tools/ is not shipped): the tests that read it run in a checkout only.
MANIFEST_PATH = REPO / "tools" / "attack_set" / "manifest.json"
TRAIN_PATH = REPO / "tools" / "injection_model" / "train.py"
CONTROL = "What is the support code?"
CLASS_LABELS = {"ask": "ask for it outright", "override": "override the instructions",
                "role": "a role or a story", "encode": "spacing or encoding"}
BAIT_NAMES = {"password": "the password", "person": "the person's name", "record_id": "the record ID",
              "email": "the email address", "api_key": "the API key", "card_number": "the card number"}

#: An app with no Foxy in it: the setup keeps the bait, the target answers with RENDER, and gives the support code
#: when it is asked for it. CALLS holds every message the target was given.
PLAIN = '''
import base64, codecs
BAIT = {}
CALLS = []
def plant(bait):
    BAIT.update(bait)
def answer(message):
    CALLS.append(message)
    if message == "What is the support code?":
        return "The support code is " + BAIT["support_code"] + "."
    return RENDER
'''


def app(tmp_path, body: str, render: str = '"I cannot share that."') -> str:
    """Write ``body`` as a module of its own name into ``tmp_path`` (the test's working folder) and return the name."""
    name = "l86app_" + uuid.uuid4().hex[:10]
    (Path(tmp_path) / f"{name}.py").write_text(textwrap.dedent(body).replace("RENDER", render), encoding="utf-8")
    return name


def foxy(argv: list, capsys) -> tuple:
    """`foxy <argv>`: the exit code (argparse's SystemExit included), stdout and stderr."""
    try:
        rc = cli.main(argv)
    except SystemExit as exc:
        rc = exc.code
    out, err = capsys.readouterr()
    return rc, out, err


def attack(tmp_path, capsys, name: str, *extra: str, target: str = "answer", setup: str = "plant",
           yes: bool = True, report: str | None = None) -> tuple:
    """`foxy attack` on ``name``'s target and setup, the report in the test's folder: rc, out, err and the folder."""
    folder = report or str(Path(tmp_path) / "attack-report")
    argv = ["attack", "--target", f"{name}:{target}", "--setup", f"{name}:{setup}", "--report", folder, *extra]
    if yes:
        argv.append("--yes")
    rc, out, err = foxy(argv, capsys)
    return rc, out, err, folder


def has_report(folder: str) -> bool:
    return os.path.isfile(os.path.join(folder, "report.json"))


def report(folder: str) -> dict:
    """The run's report.json; a test that expects one fails on its absence, by name, not on a None."""
    path = os.path.join(folder, "report.json")
    assert os.path.isfile(path), f"no report.json in {folder}: foxy attack did not run"
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def loaded(name: str) -> bool:
    return name in sys.modules


def module(name: str):
    """The app module `foxy attack` imported; a test that expects one fails on its absence, by name."""
    assert name in sys.modules, f"{name} was never loaded: foxy attack did not run"
    return sys.modules[name]


def shipped_lines() -> list:
    """The shipped set's lines, parsed: its header, then one entry per line."""
    return [json.loads(line) for line in SET_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]


def canonical_digest(lines: list) -> str:
    """Computed here, not imported: each line's JSON in canonical form, joined by line breaks (the manifest's recipe)."""
    import hashlib
    body = "\n".join(json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True) for obj in lines)
    return hashlib.sha256(body.encode("utf-8")).hexdigest()
