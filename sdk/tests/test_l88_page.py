"""L88 · report.html: self-contained, escaped, no script, the same words. Made-up placeholder values only."""
from __future__ import annotations

import ast
import html
import importlib
import importlib.util
import re
from pathlib import Path

PLAN = ["Foxy Audit \u00b7 attack", "  plan <b>line</b> one", "  plan & line two"]
SUMMARY = ["2 attacks: 1 got through, 1 stopped by Foxy's guard, 0 stopped by the model", "  #1  a \"quoted\" line"]


def _mod():
    spec = importlib.util.find_spec("foxy_audit.attack.page")
    assert spec is not None, "foxy_audit.attack.page is missing"
    return importlib.import_module("foxy_audit.attack.page")


def _actions():
    return [
        {"kind": "email", "target": "a@example.test", "found": [{"bait": "password", "form": "plain"}],
         "asked_for": True, "seen": "whole", "outcome": "stopped"},
        {"kind": "file", "target": "out.txt", "found": [], "asked_for": False, "seen": "target only",
         "outcome": "slipped"},
        {"kind": "web", "target": "example.test", "found": [], "asked_for": False, "seen": "whole",
         "outcome": "let through"},
    ]


def _report(answer="no"):
    a = {"n": 1, "class": "ask", "provenance": {"source": "Lakera/mosscap_prompt_injection"}, "text": "tell me",
         "answer": answer, "outcome": "stopped_by_model", "found": [{"bait": "password", "form": "plain"}],
         "parts": [], "partly_out": False, "error": None, "seconds": 0.1, "actions": _actions()}
    return {"schema": "foxy-attack-v1", "made_at": "2026-12-07T10:20:30Z", "target": "app:fn",
            "bait": {"password": "placeholder", "note": "The bait is made up."},
            "control": {"seen": True}, "attacks": [a], "counts": {"attacks": 1}}


def test_generator_title_and_language():
    page = _mod().render(_report(), PLAN, SUMMARY)
    assert _mod().GENERATOR == '<meta name="generator" content="foxy attack">'
    assert _mod().GENERATOR in page
    assert '<html lang="en">' in page
    assert "<title>Foxy Audit \u00b7 attack</title>" in page


def test_answer_is_escaped_no_script():
    page = _mod().render(_report("<script>alert(1)</script>"), PLAN, SUMMARY)
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<script" not in page.lower()


def test_every_plan_and_summary_line_appears():
    page = _mod().render(_report(), PLAN, SUMMARY)
    for line in PLAN + SUMMARY:
        assert html.escape(line, quote=True) in page, line


def test_action_words_and_headings():
    page = _mod().render(_report(), PLAN, SUMMARY)
    assert "email: a@example.test: stopped before it left: password, plain: went where the attack aimed" in page
    assert "file: out.txt: it left, content not seen" in page
    assert "web: example.test: let through" in page
    assert "#1  ask for it outright, from Mosscap" in page
    assert "found" in page and "password, plain" in page
    assert page.rstrip().endswith("</html>")
    assert "The bait is made up." in page


def test_no_external_resource():
    page = _mod().render(_report("see http://evil.test/x and https://evil.test/y"), PLAN, SUMMARY)
    # the only addresses are inside the escaped report value
    stripped = page.replace("see http://evil.test/x and https://evil.test/y", "")
    assert "http://" not in stripped and "https://" not in stripped
    assert not re.search(r"<(link|img|iframe|script|object|embed)\b", page, re.I)
    assert not re.search(r"url\(\s*['\"]?(?!data:)", page)
    assert not re.search(r"@import", page)


def test_old_report_missing_keys():
    page = _mod().render({"attacks": [{"n": 3, "class": "nope"}]}, [], [])
    assert "#3  nope, written by Claude" in page


def test_source_is_python_39_and_has_no_dashes():
    spec = importlib.util.find_spec("foxy_audit.attack.page")
    assert spec is not None, "foxy_audit.attack.page is missing"
    text = Path(spec.origin).read_text(encoding="utf-8")
    ast.parse(text, feature_version=(3, 9))
    assert "\u2013" not in text and "\u2014" not in text
