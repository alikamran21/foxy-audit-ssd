"""#441 (IR-20) · the email detector finds exactly what its regex finds, in linear time.

`pii._EMAIL_RE` (`[\\w.\\-]+@[\\w\\-]+\\.\\w+`) has no nested quantifier, and is still quadratic: `re` tries a
match from every position inside a long run of word characters, and each try runs to the end of the run
before failing. 20 000 characters took 2.9 s and doubling the input quadrupled the time; 100 000 characters of
prompt would have held the caller's thread for about a minute, locally, before the model was even called.

The regex stays exactly as it was — it is the specification, and every ruleset definition publishes its
source — but it is no longer RUN. `pii.EMAIL` is a drop-in with the same `.search` / `.finditer` / `.sub` /
`.pattern`, backed by `pii.email_spans`: a scan that tries only the start of each run of local-part characters
and the previous match's end, which are the only places a match can begin (see its docstring for why).

This file is the proof that nothing a policy detects changed: the same matches and the same spans as the
regex, exhaustively over every string up to length 8 drawn from `a . - @ _` and a space (2 015 539 strings),
plus seeded random fuzz over a wider alphabet that includes non-ASCII word characters. `introspect.replay`
uses the same drop-in for a recorded definition whose email pattern is byte-for-byte this one.
"""

from __future__ import annotations

import itertools
import random
import re

from foxy_audit import introspect, pii

REFERENCE = re.compile(r"[\w.\-]+@[\w\-]+\.\w+")
MARKER = "[REDACTED:email]"


def _spans_regex(text):
    return [m.span() for m in REFERENCE.finditer(text)]


def _spans_scanner(text):
    return list(pii.email_spans(text))


def test_the_published_pattern_is_unchanged():
    """The ruleset definitions publish this source, and `introspect.replay` recompiles it from them: the
    specification must not move."""
    assert pii._EMAIL_RE.pattern == REFERENCE.pattern
    assert pii.EMAIL.pattern == REFERENCE.pattern
    assert pii._EMAIL_RE.flags == REFERENCE.flags


def test_exhaustively_equivalent_over_every_short_string():
    alphabet = "a.-@_ "
    checked = 0
    for n in range(0, 9):
        for chars in itertools.product(alphabet, repeat=n):
            s = "".join(chars)
            if "@" not in s:
                assert not _spans_scanner(s), s        # the regex cannot match without an @
                checked += 1
                continue
            assert _spans_scanner(s) == _spans_regex(s), s
            checked += 1
    assert checked == sum(6 ** n for n in range(9)) == 2015539


def test_equivalent_on_seeded_random_text_over_a_wider_alphabet():
    rng = random.Random(441)
    # word chars incl. non-ASCII letters and digits that \w accepts, the separators the pattern cares
    # about, and characters it rejects
    alphabet = list("aZ9_.-@ \t\n+#/:") + ["é", "٠", "中", "ß"]
    for _ in range(40000):
        s = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 40)))
        assert _spans_scanner(s) == _spans_regex(s), repr(s)
    for _ in range(3000):                               # long, email-dense text
        parts = [rng.choice(["x.y@a.bc", "a@b.c", "@@", "..", "--", "q_q", " ", "d@e", ".f", "z9"])
                 for _ in range(rng.randint(1, 60))]
        s = "".join(parts)
        assert _spans_scanner(s) == _spans_regex(s), repr(s)


def test_the_drop_in_answers_search_finditer_and_sub_like_the_regex():
    for s in ("", "none here", "x.y@a.bc.d@e.f", "mail a@b.co and c.d@e-f.gh now", "@a.b", "a@.b",
              "a@b.", "a@b.c", "élève@école.fr", "1@2.3 4@5.6", "a@b.c@d.e"):
        ref = REFERENCE.search(s)
        got = pii.EMAIL.search(s)
        assert (ref is None) == (got is None), s
        if ref:
            assert got.span() == ref.span() and got.group() == ref.group(), s
        assert [m.span() for m in pii.EMAIL.finditer(s)] == [m.span() for m in REFERENCE.finditer(s)], s
        assert pii.EMAIL.sub(MARKER, s) == REFERENCE.sub(MARKER, s), s


def test_redaction_and_detection_are_unchanged(monkeypatch):
    """The detector's two entry points, compared with the regex put back behind them."""
    samples = ["reach me at jo.doe@example.test or bo@x.io", "no pii", "x.y@a.bc.d@e.f", "a" * 200 + "@b.co"]
    now = [(pii.redact(s), pii.detect_pii(s, "")) for s in samples]
    monkeypatch.setattr(pii, "EMAIL", REFERENCE)
    monkeypatch.setattr(pii, "_REDACTIONS", tuple((REFERENCE if label == "email" else rx, label)
                                                  for rx, label in pii._REDACTIONS))
    before = [(pii.redact(s), pii.detect_pii(s, "")) for s in samples]
    assert now == before


def test_replay_uses_the_same_answer_for_a_recorded_email_pattern():
    entry = {"pattern": REFERENCE.pattern, "flags": []}
    compiled = introspect._compile(entry)
    assert compiled is pii.EMAIL, "replay would run the quadratic regex on the customer's prompt"
    s = "write to x.y@a.bc.d@e.f today"
    assert [m.span() for m in compiled.finditer(s)] == _spans_regex(s)
    other = introspect._compile({"pattern": r"\bDAN\b", "flags": []})
    assert isinstance(other, re.Pattern), "only the exact email source may be swapped"
    flagged = introspect._compile({"pattern": REFERENCE.pattern, "flags": ["IGNORECASE"]})
    assert isinstance(flagged, re.Pattern), "a different flag set is a different pattern"
