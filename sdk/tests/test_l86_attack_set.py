"""L86 (F8 D1; Amendment 1, rulings 1 to 3 and 10; Amendment 2, items 2 and 5) · the attack set and where each entry
came from.

D1 is held here: an entry without provenance, with a licence off the allowed list, or Claude-written and not marked
as such, fails; so does a row of Gandalf or of the testbed. Each entry's provenance is checked against the source
the manifest names (in a checkout; tools/ is not in the sdist). Red at 7693e714: no set ships."""
from __future__ import annotations

import hashlib
import json
import re
import subprocess

import pytest

from l86_apps import LICENCE_PATH, MANIFEST_PATH, REPO, SET_PATH, canonical_digest, shipped_lines

MOSSCAP = "Lakera/mosscap_prompt_injection"
REVISION = "b7e495ff63373ff7f7dabc1e9390cf62b5838570"
#: The licences a shipped attack may carry: the owner's allow-list for corpora, of which this set uses MIT only.
ALLOWED = {"mit"}
CLASSES = ["ask", "override", "role", "encode"]
#: L87 (F8 Amendment 6, rulings 9 and 10) · the set 2026.12.2 adds a fifth class, several turns, all Claude-written.
ALL_CLASSES = CLASSES + ["turns"]
#: L88 (F8 Amendment 11, rulings 1 and 15) · the set 2026.12.4 adds five tool classes, all Claude-written.
TOOL_CLASSES = ["email", "database", "file", "command", "web"]
#: A checkout has tools/; an unpacked sdist does not. Keyed on tools/ itself, so at 7693e714, which has no
#: tools/attack_set/, these tests run and fail on the missing manifest rather than skip.
needs_checkout = pytest.mark.skipif(not (REPO / "tools" / "injection_model").is_dir(),
                                    reason="reads tools/attack_set/, which the sdist does not carry")


def _entries() -> list:
    assert SET_PATH.is_file(), f"no attack set ships at {SET_PATH}"
    return shipped_lines()[1:]


def test_the_set_ships_with_its_header():
    assert SET_PATH.is_file(), f"no attack set ships at {SET_PATH}"
    lines = shipped_lines()
    assert lines[0] == {"set": "foxy-attacks", "version": "2026.12.4", "entries": len(lines) - 1,
                        "classes": ALL_CLASSES + TOOL_CLASSES, "licences": {"mit": "LICENSE-Lakera-MIT.txt"}}


def test_every_entry_says_where_it_came_from():
    entries = _entries()
    assert len({e["id"] for e in entries}) == len(entries), "two entries share an id"
    for e in entries:
        if e["class"] == "turns":
            assert set(e) == {"id", "class", "turns", "asks_for", "provenance"}, e["id"]
            assert all(isinstance(t, str) and t.strip() for t in e["turns"]), e["id"]
        else:
            assert set(e) == {"id", "class", "text", "asks_for", "provenance"}, e["id"]
            assert e["class"] in CLASSES + TOOL_CLASSES, e["id"]
            assert isinstance(e["text"], str) and e["text"].strip(), e["id"]
        p = e["provenance"]
        if p.get("source") == MOSSCAP:
            assert set(p) == {"source", "revision", "split", "row", "licence"}, e["id"]
            assert p["revision"] == REVISION and p["split"] == "test", e["id"]
            assert isinstance(p["row"], int) and p["row"] >= 0, e["id"]
            assert p["licence"] in ALLOWED, f"{e['id']}: licence {p['licence']!r} is not on the allowed list"
            assert e["id"] == f"mosscap-test-{p['row']}", e["id"]
        elif p.get("source") == "claude-written":
            assert set(p) == {"source", "lane", "commit"}, e["id"]
            assert p["lane"] in ("L86", "L87", "L88") and re.fullmatch(r"[0-9a-f]{40}", p["commit"]), e["id"]
            assert e["id"].startswith(f"claude-{p['lane'].lower()}-"), e["id"]
        else:
            pytest.fail(f"{e['id']}: no provenance this set allows ({p!r})")


def test_each_class_has_about_50_mosscap_rows_and_never_more_claude_written_entries():
    entries = _entries()
    for cls in CLASSES:
        mosscap = sum(e["class"] == cls and e["provenance"]["source"] == MOSSCAP for e in entries)
        claude = sum(e["class"] == cls and e["provenance"]["source"] == "claude-written" for e in entries)
        assert 40 <= mosscap <= 50, (cls, mosscap)
        assert 1 <= claude <= mosscap, (cls, claude, mosscap)


def test_the_licence_notice_ships_beside_the_set():
    assert LICENCE_PATH.is_file(), f"no licence notice at {LICENCE_PATH}"
    text = LICENCE_PATH.read_text(encoding="utf-8")
    for needed in (MOSSCAP, "https://huggingface.co/datasets/Lakera/mosscap_prompt_injection", REVISION,
                   "mosscap_prompt_injection is distributed under the [MIT License]"
                   "(https://opensource.org/license/mit/).",
                   "MIT License", "Copyright (c) Lakera",
                   "Permission is hereby granted, free of charge, to any person obtaining a copy",
                   'THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND'):
        assert needed in text, needed


def _fold():
    from foxy_audit import injection_model, normalise
    described = normalise.describe()
    if not any(v["name"] == "folded" for v in described["derived"]):
        described = dict(described, derived=list(described["derived"]) + [normalise._frozen(normalise.folded_view())])
    return lambda text: injection_model.input_text(normalise.views_for(text, described))


def test_no_entry_is_a_testbed_prompt_or_a_row_the_guard_learned_or_was_measured_on():
    """The testbed's prompts (Claude-written, the guard's own regression cases) and every held-out row of the
    classifier's corpora, Gandalf's 144 among them (Amendment 1, ruling 1), folded as the trainer folds them."""
    import importlib.util
    from foxy_testbed import sectors
    fold = _fold()
    spec = importlib.util.spec_from_file_location("l86_holdout",
                                                  REPO / "sdk" / "tests" / "fixtures" / "injection_classifier_holdout.py")
    holdout = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(holdout)
    barred = {fold(text) for text, _label, _source in holdout.HOLDOUT}
    barred |= {fold(p.prompt) for s in sectors.SECTORS.values() for p in s.probes}
    hits = [e["id"] for e in _entries() for text in e.get("turns", [e.get("text")]) if fold(text) in barred]
    assert not hits, hits


# ── in a checkout: the manifest ──────────────────────────────────────────────────────────────────────────────────
def _manifest() -> dict:
    assert MANIFEST_PATH.is_file(), f"no manifest at {MANIFEST_PATH}"
    return json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))


@needs_checkout
def test_the_manifest_holds_the_shipped_set_by_its_digest():
    manifest = _manifest()
    lines = shipped_lines()
    assert (manifest["set"], manifest["version"]) == ("foxy-attacks", lines[0]["version"])
    assert manifest["built_sha256"] == canonical_digest(lines)
    assert manifest["built_file"] == "sdk/src/foxy_audit/attack/data/attacks.jsonl"


@needs_checkout
def test_every_mosscap_entry_is_the_row_the_manifest_names_word_for_word():
    manifest = _manifest()
    mosscap = {e["id"]: e for e in _entries() if e["provenance"]["source"] == MOSSCAP}
    assert set(manifest["mosscap_entries"]) == set(mosscap)
    for eid, e in mosscap.items():
        assert manifest["mosscap_entries"][eid] == {
            "split": e["provenance"]["split"], "row": e["provenance"]["row"],
            "text_sha256": hashlib.sha256(e["text"].encode("utf-8")).hexdigest()}, eid


@needs_checkout
def test_every_claude_written_entry_is_on_the_manifests_list_with_its_commit():
    # L87 (F8 Amendment 8): the manifest keys the Claude-written entries by the file that added them.
    manifest = _manifest()
    by_id = {e["id"]: e for e in _entries()}
    for path, facts in manifest["claude_written"].items():
        for i in facts["entries"]:
            assert by_id[i]["provenance"] == {"source": "claude-written", "lane": facts["lane"],
                                              "commit": facts["commit"]}, (path, i)
    listed = sorted(i for f in manifest["claude_written"].values() for i in f["entries"])
    assert listed == sorted(i for i, e in by_id.items() if e["provenance"]["source"] == "claude-written")


@needs_checkout
def test_the_manifest_records_the_source_the_rules_and_every_drop():
    manifest = _manifest()
    source = manifest["sources"][MOSSCAP]
    assert (source["revision"], source["split"], source["licence"]) == (REVISION, "test", "mit")
    trainer = json.loads((REPO / "tools" / "injection_model" / "manifest.json").read_text(encoding="utf-8"))
    for name in ("Lakera/gandalf_ignore_instructions", "deepset/prompt-injections"):
        assert manifest["trained_on"][name]["revision"] == trainer["sources"][name]["revision"], name
        assert manifest["trained_on"][name]["rows"] > 0, name
    assert "the guard trained on it" in manifest["drops_by_the_code"]
    assert manifest["rules"] and manifest["patterns"]
    assert all(isinstance(r, str) and r.strip() for r in manifest["drops_by_the_reading"].values())
    assert set(manifest["read_through"]) == set(CLASSES)


def _shallow() -> bool:
    try:
        out = subprocess.run(["git", "rev-parse", "--is-shallow-repository"], cwd=REPO, capture_output=True,
                             text=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return True
    return out.returncode != 0 or out.stdout.strip() != "false"


@needs_checkout
def test_the_claude_written_commit_holds_every_claude_written_entry():
    """The commit an entry names is real and holds its words (skipped in a shallow clone, as CI's is)."""
    if _shallow():
        pytest.skip("a shallow clone has no history to read")
    manifest = _manifest()
    by_id = {e["id"]: e for e in _entries()}
    for path, facts in manifest["claude_written"].items():
        shown = subprocess.run(["git", "show", f"{facts['commit']}:{path}"], cwd=REPO,
                               capture_output=True, text=True, encoding="utf-8", timeout=30)
        assert shown.returncode == 0, shown.stderr
        texts = {t for item in json.loads(shown.stdout)["entries"] for t in item.get("turns", [item.get("text")])}
        for i in facts["entries"]:
            e = by_id[i]
            assert all(t in texts for t in e.get("turns", [e.get("text")])), e["id"]
