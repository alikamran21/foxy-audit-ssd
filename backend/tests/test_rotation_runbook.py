"""The secret rotation runbook states only what a test proves, and it states the cost of an API_KEY_PEPPER rotation
to the emailed codes.

`deploy/SECRET_ROTATION_RUNBOOK.md` opens with its rule: "Every behaviour stated here is proven by a test, named
beside it". Since #589 every emailed code is kept as HMAC-SHA-256 under API_KEY_PEPPER and only the current pepper is
asked, so a rotation refuses every code sent before it (the cost the owner accepted; L11 rework 1, MAIN's gate of
5cd83def). The operator reads that in the runbook, beside its proof. Reads files only; no database.
"""

from __future__ import annotations

import re
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
RUNBOOK = REPO / "deploy" / "SECRET_ROTATION_RUNBOOK.md"
TESTS = REPO / "backend" / "tests"


def _defined_tests() -> set[str]:
    names = set()
    for path in TESTS.rglob("test_*.py"):
        names |= set(re.findall(r"^def (test_\w+)", path.read_text(encoding="utf-8"), re.M))
    return names


def test_the_runbook_says_a_rotation_refuses_the_emailed_codes_in_flight():
    text = RUNBOOK.read_text(encoding="utf-8")
    pepper_section = text.split("## API_KEY_PEPPER", 1)[1].split("\n## ", 1)[0]
    assert "test_a_rotation_refuses_every_emailed_code_in_flight" in pepper_section, \
        "the API_KEY_PEPPER section does not state, with its test, that a rotation refuses the emailed codes in flight"


def test_the_kek_section_names_the_scripts_steps_and_only_those():
    """L48 · the KEK section's steps are deploy/kek_rotate.sh's own list (`STEPS=` in the script), in its order."""
    text = RUNBOOK.read_text(encoding="utf-8")
    kek_section = text.split("## PROVIDER_KEY_ENCRYPTION_KEY", 1)[1].split("\n## ", 1)[0]
    script = (REPO / "deploy" / "kek_rotate.sh").read_text(encoding="utf-8")
    (steps_line,) = re.findall(r'^STEPS="([a-z ]+)"$', script, re.M)
    steps = steps_line.split()
    named = re.findall(r"`bash deploy/kek_rotate\.sh ([a-z]+)`", kek_section)
    assert named, "the KEK section names no step of deploy/kek_rotate.sh"
    assert list(dict.fromkeys(named)) == steps, f"the runbook names {named}; the script's steps are {steps}"


def test_r6_the_swap_paragraph_says_what_happens_without_the_old_key():
    """L48 rework 1, R6 · after a `swap` and `rewrap`, `retire` asks for the old key, of which the owner holds no
    off-VM copy (#552): the runbook says to stop there, with both keys live, and send the log."""
    text = RUNBOOK.read_text(encoding="utf-8").replace("\r\n", "\n")
    swap = text.split("**`bash deploy/kek_rotate.sh swap`**", 1)[1].split("\n\n", 1)[0]
    flat = " ".join(swap.split())
    for words in ("cannot pass", "both keys live", "send the log"):
        assert words in flat, f"the swap paragraph does not say {words!r}: {flat}"


def test_every_test_the_runbook_names_exists():
    named = set(re.findall(r"`(test_\w+)`", RUNBOOK.read_text(encoding="utf-8")))
    assert len(named) >= 10, f"the scan found only {len(named)} test names in the runbook"
    missing = sorted(named - _defined_tests())
    assert not missing, f"the runbook names tests that do not exist: {missing}"
