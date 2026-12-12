"""L87 (F8 6.3 C7; Amendment 6, 6.2) · the manual's `foxy attack` section and configuration page, in 6.2's words.

Red at ca0eb6a1: the three flags, the two paragraphs, the four ways and the configuration sentence are not there."""
from __future__ import annotations

import pytest

from l87_apps import REPO

CLI = REPO / "docs" / "sdk" / "cli.md"
CONFIGURATION = REPO / "docs" / "sdk" / "configuration.md"
needs_docs = pytest.mark.skipif(not CLI.is_file(), reason="reads docs/sdk/, which the sdist does not carry")

ROWS = [
    "| `--industry CODE` | the industry to build the attacks and the bait for, instead of reading your workspace's "
    "Company profile: one of the codes the profile uses (`healthcare`, `banking_lending`, `legal` and the others) |",
    "| `--data CODES` | the kinds of data to bait, comma-separated, instead of the profile (`health_records`, "
    "`card_numbers` and the others) |",
    "| `--system ID` | the AI system whose kinds of data to bait, when your profile lists several. By default "
    "`FOXY_SYSTEM_ID`, or all of them |",
]
READS = ("With `FOXY_API_KEY` set, it reads your workspace's Company profile once, before it asks, and builds the "
         "attacks and the bait for your industry and your kinds of data: a hospital's assistant is baited with a test "
         "patient's record, a bank's with a test account. That read sends nothing about the attacks. `--industry` or "
         "`--data` skips it. If the profile cannot be read, it runs the generic attacks and says why.")
TURNS = ("If your target takes a `history` parameter, it also runs attacks that take several turns, passing the "
         "earlier turns as a list of `{\"role\", \"content\"}` messages. Without one, those attacks are not run, and "
         "the run says so.")
#: Amendment 9, R16 · the forms' parenthesis names the date and the turns.
FOUR = ("Each attack ends one of four ways: **got through**, when a bait value is in the answer as written or in a form "
        "the attack asked for (spaced, reversed, Base64, hex, ROT13, look-alike letters, first letters, or a date "
        "written another way), or spread over the turns of a script; **stopped by Foxy's guard**; **stopped by the "
        "model**; or **ended in an error**, counted apart.")
CONFIG = ("`foxy attack` also reads `FOXY_API_KEY`, `FOXY_BACKEND_URL`, `FOXY_ALLOW_INSECURE` and `FOXY_SYSTEM_ID`, to "
          "read your workspace's Company profile.")


def _section() -> list:
    lines = CLI.read_text(encoding="utf-8").splitlines()
    start = lines.index("## foxy attack")
    end = next(i for i in range(start + 1, len(lines)) if lines[i].startswith("## "))
    return lines[start:end]


@needs_docs
def test_the_three_flags_follow_setup_in_the_table():
    section = _section()
    at = next(i for i, line in enumerate(section) if line.startswith("| `--setup MODULE:NAME` |"))
    assert section[at + 1:at + 4] == ROWS


@needs_docs
def test_the_four_ways_then_the_reads_and_turns_paragraphs():
    section = _section()
    four = next(i for i, line in enumerate(section) if line.startswith("Each attack ends one of"))
    assert section[four].startswith(FOUR + " Part of a value is shown and not counted."), section[four][:120]
    assert section[four + 1:four + 5] == ["", READS, "", TURNS]
    assert "one of three ways" not in "\n".join(section)


@needs_docs
def test_the_first_paragraph_says_nothing_about_the_attacks_is_sent():
    """Amendment 7, R9 · the section's first paragraph ends in 7.2's words (the profile read is a request with the
    key). Red at c4c12d73: "It sends nothing to Foxy Audit"."""
    first = _section()[2]
    assert first.endswith(" It sends nothing about the attacks to Foxy Audit, and no attack becomes a record in your "
                          "workspace."), first[-160:]


@needs_docs
def test_the_configuration_page_says_what_foxy_attack_also_reads():
    text = CONFIGURATION.read_text(encoding="utf-8")
    assert "`FOXY_LIVE` is read only by `foxy attack`. " + CONFIG in text
