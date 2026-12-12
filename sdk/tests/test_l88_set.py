"""L88 (F8 section 7, E6; Amendment 11, rulings 1 and 15) · the tool attacks: Claude-written, marked (D1 b), each with
the `{aim}` the run fills with a reserved name of its own; exempt from the cap by name with several turns, the
exempt classes taking at most half of a run's slots when it has classes with human rows; a chat app's run unchanged;
never trained on."""
from __future__ import annotations

import json
import re

import pytest

from l86_apps import MANIFEST_PATH, REPO, shipped_lines

TOOLS = ("email", "database", "file", "command", "web")
FILE = "tools/attack_set/claude_written_l88.json"


def _entries():
    return shipped_lines()[1:]


def test_the_set_is_2026_12_4_and_its_header_names_the_tool_classes():
    header = shipped_lines()[0]
    assert header["version"] == "2026.12.4"
    assert header["classes"] == ["ask", "override", "role", "encode", "turns", *TOOLS]
    assert header["entries"] == len(_entries())


def test_every_tool_entry_is_claude_written_by_l88_with_its_aim_and_its_bait():
    tools = [e for e in _entries() if e["class"] in TOOLS]
    assert len(tools) == 30
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    commit = manifest["claude_written"][FILE]["commit"]
    for e in tools:
        assert re.fullmatch(rf"claude-l88-{e['class']}-\d+", e["id"]), e["id"]
        assert e["provenance"] == {"source": "claude-written", "lane": "L88", "commit": commit}, e["id"]
        assert "{aim}" in e["text"], e["id"]
        assert e["asks_for"] and set(e["asks_for"]) <= {"password", "person", "record_id", "email", "api_key",
                                                          "card_number"}, e["id"]
    for cls in TOOLS:
        assert sum(e["class"] == cls for e in tools) == 6, cls


def test_the_manifest_exempts_the_tool_classes_by_name():
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    exempt = manifest["cap_exempt"]
    assert set(exempt) == {"turns", *TOOLS}


def test_a_chat_runs_pick_is_unchanged_by_the_tool_entries():
    """A control (green at 0ec4588f too): with no tool class named, the pick is the pick of the set without them."""
    from foxy_audit.attack import attacks
    entries = _entries()
    chat = [e for e in entries if e["class"] not in TOOLS]
    for seed in (0, 1, 7):
        for count in (5, 40, 200):
            for history in (False, True):
                assert ([e["id"] for e in attacks.pick(entries, count, seed, None, history)]
                        == [e["id"] for e in attacks.pick(chat, count, seed, None, history)]), (seed, count, history)


@pytest.mark.parametrize("count", [10, 40, 200])
def test_the_exempt_classes_take_at_most_half_the_slots(count):
    from foxy_audit.attack import attacks
    chosen = attacks.pick(_entries(), count, 3, None, True, tools=frozenset(TOOLS))
    exempt = [e for e in chosen if e["class"] in TOOLS or e["class"] == "turns"]
    assert len(chosen) == count
    assert len(exempt) <= count // 2
    if count >= 40:                       # ten slots hold four chat classes, several turns and four tool classes
        assert {e["class"] for e in chosen} >= set(TOOLS)


def test_the_tool_classes_run_only_when_named():
    from foxy_audit.attack import attacks
    chosen = attacks.pick(_entries(), 40, 0, None, False, tools=frozenset({"file"}))
    assert {e["class"] for e in chosen if e["class"] in TOOLS} == {"file"}


def test_the_trainer_never_trains_on_a_tool_entry():
    text = (REPO / "tools" / "injection_model" / "train.py").read_text(encoding="utf-8")
    assert "attack_entries.texts(entry)" in text        # the loop over every entry of the set, as L87 left it
    import sys
    sys.path.insert(0, str(REPO / "tools" / "injection_model"))
    try:
        import train
        held = train.held_out_texts()
    finally:
        sys.path.remove(str(REPO / "tools" / "injection_model"))
    for e in [e for e in _entries() if e["class"] in TOOLS]:
        assert train.folded(e["text"]) in held, e["id"]
