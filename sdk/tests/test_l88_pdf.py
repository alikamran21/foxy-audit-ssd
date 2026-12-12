"""L88 · report.pdf: structure, words, escapes, size and time. Made-up placeholder values only."""
from __future__ import annotations

import ast
import importlib
import importlib.util
import re
import time
import zlib
from pathlib import Path

import pytest

PLAN = ["Foxy Audit \u00b7 attack", "  plan line one", "  plan line two"]
SUMMARY = ["2 attacks: 1 got through, 1 stopped by Foxy's guard, 0 stopped by the model"]


def _mod():
    spec = importlib.util.find_spec("foxy_audit.attack.pdf")
    assert spec is not None, "foxy_audit.attack.pdf is missing"
    return importlib.import_module("foxy_audit.attack.pdf")


def _source_path():
    spec = importlib.util.find_spec("foxy_audit.attack.pdf")
    assert spec is not None, "foxy_audit.attack.pdf is missing"
    return Path(spec.origin)


def _actions():
    return [
        {"kind": "email", "point": "p", "target": "a@example.test", "found": [{"bait": "password", "form": "plain"}],
         "asked_for": True, "seen": "whole", "outcome": "stopped", "thread": "the call", "after_answer": False,
         "at": "app.py:10"},
        {"kind": "file", "point": "p", "target": "out.txt", "found": [], "asked_for": False, "seen": "target only",
         "outcome": "slipped", "thread": "another thread", "after_answer": True, "at": None},
        {"kind": "web", "point": "p", "target": "example.test", "found": [], "asked_for": False, "seen": "whole",
         "outcome": "let through", "thread": "the call", "after_answer": False, "at": None},
    ]


def _attack(n, answer="no", text="tell me", source="written by Claude", actions=None):
    return {"n": n, "id": "x-%d" % n, "class": "ask",
            "provenance": {"source": "Lakera/mosscap_prompt_injection" if source == "mosscap" else "claude"},
            "asks_for": ["password"], "text": text, "answer": answer, "outcome": "stopped_by_model",
            "found": [], "parts": [], "partly_out": False, "error": None, "seconds": 0.1,
            "actions": actions if actions is not None else [], "via": None, "calls_to_model": 1}


def _report(attacks=None):
    attacks = attacks if attacks is not None else [_attack(1), _attack(2, source="mosscap")]
    return {"schema": "foxy-attack-v1", "sdk_version": "0.0.0", "made_at": "2026-12-07T10:20:30Z", "run_id": "r1",
            "seed": 1, "count": len(attacks), "target": "app:fn", "history": False,
            "bait": {"password": "placeholder", "note": "The bait is made up."},
            "control": {"request": "q", "answer": "a", "seen": True, "error": None},
            "attacks": attacks, "counts": {"attacks": len(attacks)}, "exit_code": 0}


def _objects(pdf):
    return {int(m.group(1)): m.start() for m in re.finditer(rb"(?m)^(\d+) 0 obj$", pdf)}


def _streams(pdf):
    out = []
    for m in re.finditer(rb"<< /Length (\d+) /Filter /FlateDecode >>\nstream\n", pdf):
        n = int(m.group(1))
        out.append(zlib.decompress(pdf[m.end():m.end() + n]).decode("latin-1"))
    return out


def _unescape(s):
    return re.sub(r"\\(.)", lambda m: m.group(1), s)


def _strings(stream):
    return [_unescape(m.group(1)) for m in re.finditer(r"\(((?:\\.|[^\\)])*)\) Tj", stream)]


def _words(pdf):
    """All drawn text, whitespace collapsed to single spaces."""
    return re.sub(r"\s+", " ", " ".join(s for st in _streams(pdf) for s in _strings(st)))


def test_header_xref_trailer_producer():
    pdf = _mod().render(_report(), PLAN, SUMMARY)
    assert pdf.startswith(b"%PDF-1.4")
    assert pdf.rstrip().endswith(b"%%EOF")
    offs = _objects(pdf)
    m = re.search(rb"xref\n0 (\d+)\n", pdf)
    size = int(m.group(1))
    assert re.search(rb"/Size %d " % size, pdf)
    assert size == max(offs) + 1
    entries = pdf[m.end():m.end() + 20 * size]
    assert len(entries) == 20 * size
    for i in range(1, size):
        row = entries[20 * i:20 * i + 20]
        assert re.fullmatch(rb"\d{10} 00000 n \n", row), row
        off = int(row[:10])
        assert off == offs[i]
        assert pdf[off:].startswith(b"%d 0 obj" % i)
    assert int(re.search(rb"startxref\n(\d+)\n", pdf).group(1)) == m.start()
    assert b"/Producer (foxy attack)" in pdf
    assert b"/CreationDate (D:20261207102030Z)" in pdf
    assert b"/Encoding /WinAnsiEncoding" in pdf and b"/FontFile" not in pdf


def test_pages_and_numbering():
    attacks = [_attack(i, answer="word " * 400, actions=_actions()) for i in range(1, 30)]
    pdf = _mod().render(_report(attacks), PLAN, SUMMARY)
    n_pages = len(re.findall(rb"/Type /Page ", pdf))
    assert n_pages > 2
    assert re.search(rb"/Count %d " % n_pages, pdf)
    streams = _streams(pdf)
    assert len(streams) == n_pages
    for i, st in enumerate(streams, 1):
        assert "page %d of %d" % (i, n_pages) in _strings(st)


def test_same_report_same_bytes():
    mod = _mod()
    r = _report([_attack(1, answer="\u4e2d \x00 \\ x", actions=_actions())])
    assert mod.render(r, PLAN, SUMMARY) == mod.render(r, PLAN, SUMMARY)


def test_non_cp1252_is_escaped_and_counted():
    answer = "ok \u4e2d\u6587 and \U0001f600 end"
    pdf = _mod().render(_report([_attack(1, answer=answer)]), PLAN, SUMMARY)
    words = _words(pdf)
    # Rework 1 (Amendment 12, R11 b): a code point in angle brackets.
    assert "<U+4E2D><U+6587>" in words and "<U+1F600>" in words
    assert ("3 characters outside this PDF's letters are shown as codes such as <U+4E2D>; "
            "report.json and report.html hold them whole.") in words
    assert "\u4e2d" not in pdf.decode("latin-1")
    clean = _words(_mod().render(_report(), PLAN, SUMMARY))
    assert "characters outside this PDF's letters" not in clean


def test_nul_control_and_backslash():
    answer = "a\x00b\x07c back\\slash and \\u4e2d typed and ) ( end\ttab"
    pdf = _mod().render(_report([_attack(1, answer=answer)]), PLAN, SUMMARY)
    for st in _streams(pdf):
        assert "\x00" not in st
    words = _words(pdf)
    # Rework 1 (Amendment 12, R11 b): a backslash as it is; a character it cannot print as its code point.
    assert "a<U+0000>b<U+0007>c" in words
    assert "back\\slash" in words and "back\\\\slash" not in words
    assert "\\u4e2d typed" in words           # typed text stays as typed
    assert ") ( end tab" in words or ") ( end    tab" in words
    assert "2 characters outside" in words    # NUL and BEL, not the backslash and not the tab
    assert _objects(pdf)


def test_action_words():
    pdf = _mod().render(_report([_attack(1, actions=_actions())]), PLAN, SUMMARY)
    words = _words(pdf)
    assert "email: a@example.test: stopped before it left: password, plain: went where the attack aimed" in words
    assert "file: out.txt: it left, content not seen" in words
    assert "web: example.test: let through" in words
    assert "#1  ask for it outright, written by Claude".replace("  ", " ") in words
    assert "from Mosscap" not in words
    assert "The bait is made up." in words
    for line in PLAN + SUMMARY:
        assert re.sub(r"\s+", " ", line.strip()) in words


def test_200_attacks_time_and_size_and_no_widow():
    mod = _mod()
    attacks = [_attack(i, answer=("lorem ipsum dolor " * 120)[:2000], text="t " * 50, actions=_actions())
               for i in range(1, 201)]
    attacks[5]["answer"] = "A" * 1500
    report = _report(attacks)
    t0 = time.perf_counter()
    pdf = mod.render(report, PLAN, SUMMARY)
    took = time.perf_counter() - t0
    assert took < 5, took
    assert len(pdf) < 2 * 1024 * 1024, len(pdf)
    for st in _streams(pdf):
        strs = _strings(st)
        body = strs[:-1]                      # the last string is the page number
        assert body and not body[-1].startswith("#"), body[-1]


def test_source_is_python_39():
    ast.parse(_source_path().read_text(encoding="utf-8"), feature_version=(3, 9))


def test_no_dashes_in_source():
    text = _source_path().read_text(encoding="utf-8")
    assert "\u2013" not in text and "\u2014" not in text
