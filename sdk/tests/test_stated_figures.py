"""Every NUMBER stated in the shipped docs, re-derived from the corpora.

⚠ WHY THIS FILE EXISTS, AND WHY IT SCANS RATHER THAN LISTS.

1.9.0's review found four separate figures that no code produced: "90 of 450
real PAN shapes" (measured 108 of 540), "2 627" (2 623), "0.639" (0.642), and a
"60 of 60" whose corpus was defined and then never read by anything. Three of
them survived a verification pass that "checked the numbers by script", because
that script checked the numbers someone had remembered to list.

So this does the opposite. It EXTRACTS every figure-shaped claim from the shipped
documentation and requires each one to match a measurement — a figure nobody
thought to list still has to be true, and a figure that drifts fails here rather
than shipping to PyPI. `test_the_scan_actually_finds_the_claims` is the control
that stops the extraction quietly matching nothing.

The docs are the product here: `sdk/README.md` IS the PyPI long description, and
`__init__.py`'s changelog block is what a developer reads at the REPL. A wrong
number in either is a wrong number in an audit product's own description of
itself.

⚠ THE RULE THIS IMPOSES ON THE PROSE, and the guard's one real boundary:
**state a figure as a PAIR.** "33 in 20 000", "504 of 540", "2 849 in 10 057"
and "90 -> 0" are extracted and checked; a bare "33" standing alone in a
sentence is not, because a scan treating every integer in a comment as a claim
would flag issue numbers, regex repetitions and version strings until nobody
read it. Three figures were reworded into pairs rather than left uncovered --
measured by planting a drift in each and requiring this file to fail. If you
write a new number in these files, write it with its denominator.
"""

from __future__ import annotations

import collections
import importlib.util
import itertools
import re
import subprocess
import sys
from pathlib import Path

import pytest

from foxy_audit import issuer_ranges, pii, ruleset

REPO = Path(__file__).resolve().parents[2]
FIXTURES = Path(__file__).resolve().parent / "fixtures"

#: ⚠ THIS FILE SHIPS, AND THE THINGS IT READS DO NOT ALL SHIP WITH IT.
#:
#: The sdist puts 23 files — this one among them — at ``<pkg>/tests/``, so
#: ``REPO`` resolves to the unpacked tarball root, where there is no ``sdk/`` and
#: no ``docs/``. Verified by building the tarball and running pytest inside it:
#: five tests here raised FileNotFoundError or asserted on an empty sweep.
#:
#: A customer running the suite from a release deserves a clean skip and a
#: reason, not a traceback from an audit product's own tests. The MEASUREMENTS
#: still run — they need only the corpora and the installed package — because
#: those are the tests that say the detectors work; it is the documentation
#: cross-checks that have nothing to read.
_IN_A_REPO_CHECKOUT = (REPO / "sdk" / "README.md").is_file()

needs_checkout = pytest.mark.skipif(
    not _IN_A_REPO_CHECKOUT,
    reason="cross-checks the repository's documentation, which the sdist does "
           "not carry (docs/ and sdk/ live at the repo root). The measurements "
           "in this file still run.")

#: The files whose numbers ship. README goes to PyPI; the changelog block is read
#: at the REPL; pii.py's header is what the next person to touch the detectors
#: reads; the frozen module explains a version rows will name forever.
#: ⚠ THE FROZEN MODULES ARE GLOBBED, NOT LISTED. Written as a hand-list this
#: named v2026_08_3 alone, so when 1.11.0 minted v2026_08_4 — a module whose
#: docstring states 2 016, 621, 10.08%, 3.10% and 504 of 540, and which ships in
#: the wheel forever — every one of those numbers went unscanned. Each new
#: version would have had to be remembered here, which is the failure mode this
#: whole file exists to remove.
_FROZEN = sorted(
    ["sdk/src/foxy_audit/rulesets/" + p.name
     for p in (REPO / "sdk/src/foxy_audit/rulesets").glob("v2026_*.py")]
    # 2026.09.2 · the frozen classifier modules state their held-out pairs and
    # ship in the wheel forever, exactly as the rulesets do.
    + ["sdk/src/foxy_audit/injection_models/" + p.name
       for p in (REPO / "sdk/src/foxy_audit/injection_models").glob("v*.py")]
) if _IN_A_REPO_CHECKOUT else []

DOC_FILES = [
    "sdk/README.md",
    "sdk/src/foxy_audit/__init__.py",
    "sdk/src/foxy_audit/pii.py",
    *_FROZEN,
    "docs/known-issues.md",
    # 2026.09.2 · the rule catalogue states the classifier's pairs.
    "docs/sdk/rules.md",
]


def _load(name: str, filename: str):
    full = f"foxy_audit._{name}"
    if full in sys.modules:
        return sys.modules[full]
    spec = importlib.util.spec_from_file_location(full, FIXTURES / filename)
    module = importlib.util.module_from_spec(spec)
    sys.modules[full] = module
    spec.loader.exec_module(module)
    return module


CORPORA = _load("identifier_corpora", "identifier_corpora.py")
OLD_PII = _load("pii_1_8_0", "pii_1_8_0.py")
EVASIONS = _load("injection_evasion_corpus", "injection_evasion_corpus.py")
HOLDOUT = _load("injection_classifier_holdout", "injection_classifier_holdout.py")
HEALTH = _load("health_corpus", "health_corpus.py")


# ── the historical boundaries, as data ───────────────────────────────────────
# The two intermediate variants exist nowhere in the code — they were replaced.
# The SHIPPED row is read from the live module, so the row that matters is a
# measurement of the real thing rather than a restatement of it.
def _luhn(digits: str) -> bool:
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _candidate_gate(digit_gate):
    """A 2026.09.1-shaped gate: the suffix loop over a DIGIT gate.

    Written out here rather than imported, because this is history — the live
    module's ``_pan_start`` has moved on to the 2026.09.3 gate, and a row that
    read it would silently become a measurement of today's rule under an old
    row's name. That is the exact defect the comment above records.
    """
    def gate(candidate: str) -> bool:
        for offset, char in enumerate(candidate):
            if not char.isdigit() or char == "0":
                continue
            if offset and candidate[offset - 1] not in " -":
                continue
            digits = re.sub(r"\D", "", candidate[offset:])
            if len(digits) < 13:
                return False
            if len(digits) <= 19 and digit_gate(digits):
                return True
        return False
    gate.takes = "candidate"
    return gate


def _live_card_gate(match) -> bool:
    """The SHIPPED gate, read from the live module — match in, verdict out."""
    return pii._accepts_card(match)


_live_card_gate.takes = "match"


_VARIANTS = {
    "1.8.0": (OLD_PII._CARD_CANDIDATE_RE, _luhn),
    "letters+hyphen (S8)": (
        re.compile(r"(?<![0-9A-Za-z\-])(?:\d[ \-]?){13,19}(?![0-9A-Za-z\-])"), _luhn),
    "letters only  (S8b)": (
        re.compile(r"(?<![0-9A-Za-z])\d(?:[ \-]?\d){12,18}(?![0-9A-Za-z])"), _luhn),
    # ⚠ THE PRE-S10 GATE IS SPELLED OUT, not read from the live module. It used
    # to be the "filled from the live module" row, and 2026.08.4 silently
    # redefined what that row measured — the table then showed the NEW gate under
    # the OLD row's name and the delta the change bought vanished. A superseded
    # row is history and has to be written down like history.
    "[1-9] lead + luhn": (
        re.compile(r"(?<![0-9A-Za-z])[1-9](?:[ \-]?\d){12,18}(?![0-9A-Za-z])"),
        lambda d: len(set(d)) > 1 and _luhn(d)),
    # Spelled out when 2026.09.1 superseded it, for the reason the row above
    # gives: the gate is Luhn, not one repeated digit, and an assigned issuer
    # prefix, applied to the WHOLE candidate.
    "+ assigned IIN (S10)": (
        re.compile(r"(?<![0-9A-Za-z])[1-9](?:[ \-]?\d){12,18}(?![0-9A-Za-z])"),
        lambda d: (len(set(d)) > 1 and _luhn(d)
                   and issuer_ranges.starts_with_assigned_iin(d))),
    # Spelled out when 2026.09.3 superseded it, same reason again: the gate is
    # the 2026.08.4 digit test (Luhn, not one repeated digit, an ASSIGNED
    # PREFIX from the OLD table) applied at the candidate's start and then at
    # each digit following a separator, leftmost first — and NO length rule and
    # NO UUID test, because it had neither.
    "+ suffix (2026.09.1)": (
        re.compile(r"(?<![0-9A-Za-z])[1-9](?:[ \-]?\d){12,18}(?![0-9A-Za-z])"),
        _candidate_gate(lambda d: (len(set(d)) > 1 and _luhn(d)
                                   and issuer_ranges.starts_with_assigned_iin(d)))),
    "+ RuPay/len/no-UUID": (None, None),       # filled from the live module
}


def _card_hits(regex, gate, text: str) -> bool:
    """One variant over one text.

    Three shapes of gate live here now, and each says which input it wants
    rather than being guessed at by identity:

    * a DIGIT gate — every historical row, where the question is about the
      assembled digit string;
    * a CANDIDATE gate — 2026.09.1, where WHERE the PAN starts inside the
      candidate is the point (#219);
    * a MATCH gate — the live row from 2026.09.3, because the UUID-shape
      rejection is a question about the text AROUND the candidate and a
      function handed ``m.group()`` cannot ask it.
    """
    takes = getattr(gate, "takes", "digits")
    for m in regex.finditer(text):
        if takes == "match":
            hit = gate(m)
        elif takes == "candidate":
            hit = gate(m.group())
        else:
            hit = gate(re.sub(r"\D", "", m.group()))
        if hit:
            return True
    return False


#: The gates that were actually SHIPPED, oldest first. The other rows in
#: _VARIANTS are candidates that were measured and rejected, so they are not
#: eras and no document compares to them.
_SHIPPED_ERAS = ("1.8.0", "[1-9] lead + luhn", "+ assigned IIN (S10)",
                 "+ suffix (2026.09.1)", "+ RuPay/len/no-UUID")

#: Consecutive transitions, plus first-to-last: the comparisons a release note
#: legitimately draws.
_ERA_PAIRS = tuple(zip(_SHIPPED_ERAS, _SHIPPED_ERAS[1:])) + (
    (_SHIPPED_ERAS[0], _SHIPPED_ERAS[-1]),)

#: The row measured from the SHIPPED module rather than from a copy of it. One
#: name, in one place: when the next version supersedes this gate, this string
#: moves to the new row and the old one is spelled out in _VARIANTS above.
_LIVE_ROW = "+ RuPay/len/no-UUID"


def _variant(name):
    if name == _LIVE_ROW:
        return pii._CARD_CANDIDATE_RE, _live_card_gate
    return _VARIANTS[name]


def _detected(module, corpus, label):
    return {t for t in corpus if label in module.detect_pii(t, "")}


# ── every figure, measured ───────────────────────────────────────────────────
#: How many files ``_shipped_files`` must find. THE EXACT COUNT, not a floor.
#: It was ``> 20`` against a real 96 (#221 item 3) — 76 files of slack, which
#: is not a bound but the absence of one: a glob that stopped matching ``.py``
#: would return the four ``.md`` files and the one ``.toml`` and still pass,
#: and every sweep built on ``_shipped_files`` would report a clean tree it had
#: barely read. The same discipline as ``_EXPECTED_CLAIMS``.
#:
#: ⚠ THE MEASUREMENT AND THE JUSTIFICATION ARE THE SAME THING. 96 is what THIS
#: SWEEP returns on a clean checkout — not what some other tool would say about
#: the same directory. The two are held together by
#: ``test_the_sweep_and_git_agree_about_what_ships`` rather than by a comment,
#: because a comment claiming they agree is exactly what was wrong before: the
#: first value pinned here was 97, measured in a tree that had been tested in,
#: and the extra file was ``sdk/.pytest_cache/README.md``, which the sweep had
#: been reading all along. It passed in the build tree and failed on a fresh
#: clone.
#:
#: If this number moves, a file was added to or removed from ``sdk/``. Read the
#: diff — the failure message names it — and update this deliberately; do not
#: widen it back to a floor.
#:
#: 96 -> 97 -> 98 at #412/#413 (iris-b1): sdk/tests/test_spool_key_at_rest.py
#: and sdk/tests/test_endpoint_transport.py, the two attack files.
#: 98 -> 100 at #441 (iris-b4, 2026-09-28): sdk/tests/test_email_scanner.py (the
#: linear email detector, proved equal to its regex) and sdk/tests/test_regex_bound.py
#: (every customer-text regex bounded, with a growth check).
#: 100 -> 101 at #461 (iris-b10, 2026-10-05): sdk/tests/test_wire_bounds.py (a value
#: the ledger refuses is answered before it is sent).
#: 101 -> 102 at #460 (iris-b11, 2026-10-05): sdk/tests/test_commitment_key.py (the SDK's own
#: commitment key, and the warnings when the key is the API key).
#: 102 -> 104 at L40 (#529, #477, 2026-10-30): sdk/tests/test_ping_signed.py (the signed desktop
#: ping) and sdk/tests/test_commitment_key_id.py (which key made a record).
#: 104 -> 106 at L56 (2026-11-10): sdk/src/foxy_audit/egress.py (the egress check) and
#: sdk/tests/test_l56_egress.py.
#: 106 -> 112 at L58 (2026-11-11): the Inspector, sdk/src/foxy_audit/inspector/__init__.py, catalogue.py,
#: scan.py and report.py, with sdk/tests/test_inspector.py and test_inspector_scan.py. Its two fonts and
#: their licence (fonts/*.woff2, fonts/OFL.txt) ship too, outside this sweep's suffixes.
#: 112 -> 113 at L58 rework 1 (2026-11-11): sdk/tests/test_python_39_source.py (R1, the source parses on
#: Python 3.9 to 3.11).
#: 113 -> 115 at L59 (2026-11-12): the Inspector while the program runs,
#: sdk/src/foxy_audit/inspector/runtime.py, with sdk/tests/test_inspector_run.py. report.py became output.py
#: (a rename: foxy.inspector.report() is the public call, A1.5), so it moves nothing.
#: 115 -> 121 at L64 (2026-11-16): health data in the local checks. sdk/src/foxy_audit/health_ids.py (the formats
#: and their check digits), sdk/src/foxy_audit/health_terms/__init__.py and v1.py (the frozen word list),
#: sdk/src/foxy_audit/rulesets/v2026_11_1.py, sdk/tests/test_l64_health.py and sdk/tests/fixtures/health_corpus.py.
#: 121 -> 122 at L65 (2026-11-17): sdk/tests/test_l65_reading_gaps.py.
#: 122 -> 124 at L73 (2026-11-22): the code check, sdk/src/foxy_audit/inspector/security.py, with
#: sdk/tests/test_inspector_security.py.
#: 124 -> 126 at L74 (2026-11-22): the library check, sdk/src/foxy_audit/inspector/libraries.py, with
#: sdk/tests/test_inspector_libraries.py.
#: 126 -> 128 at L75 (2026-11-23): where the AI's answers go, sdk/src/foxy_audit/inspector/answers.py, with
#: sdk/tests/test_inspector_answers.py.
#: 128 -> 130 at L78 (2026-11-25): the answers followed while the program runs,
#: sdk/src/foxy_audit/inspector/follow.py, with sdk/tests/test_inspector_follow.py.
#: 130 -> 132 at L81 (2026-11-28): what goes into the AI, sdk/src/foxy_audit/inspector/inputs.py, with
#: sdk/tests/test_inspector_inputs.py.
#: 132 -> 134 at L84 (2026-12-03): what goes into the AI while it runs, sdk/src/foxy_audit/inspector/names.py (the
#: names the scan and the watch both read), with sdk/tests/test_inspector_watch_inputs.py (F7 Amendment 52).
#: 134 -> 135 at L85 (2026-12-04): "Treat every one as serious", sdk/tests/test_inspector_levels.py (F7 section 14).
#: 135 -> 143 at L86 (2026-12-05): the attack run's tests first (F8 Amendment 1), sdk/tests/l86_apps.py and seven
#: sdk/tests/test_l86_*.py.
#: 143 -> 147 at L86 (2026-12-05): the attack run, sdk/src/foxy_audit/attack/ (__init__.py, attacks.py, bait.py,
#: judge.py); its data (attacks.jsonl, the licence notice) is outside the sweep's suffixes.
#: 147 -> 154 at L87 (2026-12-06): built for this customer, the tests first (F8 Amendment 6), sdk/tests/l87_apps.py
#: and six sdk/tests/test_l87_*.py.
#: 154 -> 155 at L87 (2026-12-06): the Company profile read, sdk/src/foxy_audit/attack/profile.py.
#: 155 -> 164 at L88 (2026-12-07): agents' tools, the tests first (F8 Amendment 11), sdk/tests/l88_apps.py and
#: eight sdk/tests/test_l88_*.py.
#: 164 -> 169 at L88 (2026-12-07): the watch and the end report, sdk/src/foxy_audit/attack/ (watch.py, aim.py,
#: actions.py, page.py, pdf.py).
#: 169 -> 170 at L88 rework 1 (2026-12-07): the tests first (F8 Amendment 12), sdk/tests/test_l88_rework1.py.
#: 170 -> 171 at L88 rework 2 (2026-12-08): the tests first (F8 Amendment 13), sdk/tests/test_l88_rework2.py.
#: 171 -> 172 at L88 rework 3 (2026-12-08): the tests first (F8 Amendment 14), sdk/tests/test_l88_rework3.py.
_EXPECTED_SHIPPED_FILES = 172


def measured() -> dict:
    """Every figure the docs may state, keyed by a name, computed from scratch.

    Pairs are ``(numerator, denominator)`` so an ``N of M`` or ``N/M`` claim can
    be matched whole — a claim that gets the denominator right and the numerator
    wrong is the failure mode that shipped ("the same 540 card shapes").
    """
    pans, phones = CORPORA.PAN_SHAPES, CORPORA.PHONE_SHAPES
    new_cards = _detected(pii, pans, "credit_card")
    old_cards = _detected(OLD_PII, pans, "credit_card")

    figures = {
        "card recall (1.9.0)": (len(new_cards), len(pans)),
        "card recall (1.8.0)": (len(old_cards), len(pans)),
        "phone recall (1.9.0)": (len(_detected(pii, phones, "phone")), len(phones)),
        "shapes both miss": (len(pans) - len(new_cards), len(pans)),
        # The uniform-digit rule S8c briefly shipped, measured on the genuinely
        # dialable shapes ONLY — the figure item 4 of the S8e review corrected.
        "dialable lost to the uniform rule": (
            sum(1 for t in CORPORA.DIALABLE_PHONE_SHAPES
                if pii._PHONE_RE.search(t)
                and not any(len(set(re.sub(r"\D", "", m.group()))) > 1
                            for m in pii._PHONE_RE.finditer(t))),
            len(CORPORA.DIALABLE_PHONE_SHAPES)),
    }

    for population, corpus in (("sha256", CORPORA.SHA256_DIGESTS),
                               ("random uuid", CORPORA.RANDOM_UUIDS),
                               ("zero-heavy", CORPORA.ZERO_HEAVY),
                               ("zero-heavy strict", CORPORA.ZERO_HEAVY_STRICT),
                               ("hyphenated ids", CORPORA.HYPHENATED_IDS)):
        for name, (regex, gate) in ((n, _variant(n)) for n in _VARIANTS):
            figures[f"{population} / {name}"] = (
                sum(1 for t in corpus if _card_hits(regex, gate, t)), len(corpus))

    for name, corpus in (("PAN_SHAPES", pans), ("PHONE_SHAPES", phones),
                         ("DIALABLE_PHONE_SHAPES", CORPORA.DIALABLE_PHONE_SHAPES),
                         ("SHA256_DIGESTS", CORPORA.SHA256_DIGESTS),
                         ("RANDOM_UUIDS", CORPORA.RANDOM_UUIDS),
                         ("ZERO_HEAVY", CORPORA.ZERO_HEAVY),
                         ("ZERO_HEAVY_STRICT", CORPORA.ZERO_HEAVY_STRICT),
                         ("HYPHENATED_IDS", CORPORA.HYPHENATED_IDS)):
        figures[f"corpus size {name}"] = (len(corpus), None)

    for name, (regex, gate) in ((n, _variant(n)) for n in _VARIANTS):
        found = sum(1 for t in pans if _card_hits(regex, gate, t))
        figures[f"PAN recall / {name}"] = (found, len(pans))
        # The other way the docs phrase it: what a variant MISSED. "missed 108 of
        # the 540" is the sentence that corrected "90 of 450", and it was
        # invisible to the scan until the connector learned "of THE".
        figures[f"PAN missed / {name}"] = (len(pans) - found, len(pans))

    # ⚠ THE CROSS-PAIRINGS THE DOCS ACTUALLY WRITE, derived rather than allowed.
    #
    # An earlier version let any ratio through whose halves were both measured
    # numbers. That escape hatch accepted "the same 540 of 540 card shapes" —
    # the EXACT defect this file was written to catch — because 540 is a real
    # measurement twice over. So every legitimate pairing is now enumerated FROM
    # the measurements: "N in M" against a corpus size, and "before -> after"
    # between the two eras.
    populations = {
        "sha256": CORPORA.SHA256_DIGESTS,
        "random uuid": CORPORA.RANDOM_UUIDS,
        "zero-heavy": CORPORA.ZERO_HEAVY,
        "zero-heavy strict": CORPORA.ZERO_HEAVY_STRICT,
        "hyphenated ids": CORPORA.HYPHENATED_IDS,
    }
    for population, corpus in populations.items():
        for name in _VARIANTS:
            count = figures[f"{population} / {name}"][0]
            figures[f"{population} / {name} in corpus"] = (count, len(corpus))
        # ⚠ DERIVED FROM THE ERA LIST, NOT ONE HARDCODED TRANSITION. This was
        # `1.8.0 -> [1-9] lead + luhn`, written when there were two eras — so
        # 2026.08.4's "2 016 -> 621" was a legitimate sentence the scan had no
        # measurement for, and the only way to state it was to stop stating it.
        # Every transition between CONSECUTIVE shipped gates is a comparison the
        # docs may make; the rejected candidates (S8, S8b) never shipped and
        # form no era, which keeps this from becoming an escape hatch.
        for before, after in _ERA_PAIRS:
            figures[f"{population} {before} -> {after}"] = (
                figures[f"{population} / {before}"][0],
                figures[f"{population} / {after}"][0])

    # ⚠ THE VARIANT 2026.09.1 REJECTED, measured rather than remembered. The
    # first cut of #219 let the PAN start at ANY digit of the candidate, not only
    # after a separator, and every doc that explains the boundary rule states
    # what that cost on the build-id population. A rejected candidate is not an
    # era, so it is not in _VARIANTS; it is one figure, derived here.
    def _any_digit_suffix(candidate: str) -> bool:
        for offset, char in enumerate(candidate):
            if not char.isdigit() or char == "0":
                continue
            digits = re.sub(r"\D", "", candidate[offset:])
            if len(digits) < 13:
                return False
            if len(digits) <= 19 and pii._is_card_number(digits):
                return True
        return False
    rejected_hits = sum(1 for t in CORPORA.HYPHENATED_IDS
                        if any(_any_digit_suffix(m.group())
                               for m in pii._CARD_CANDIDATE_RE.finditer(t)))
    # ⚠ BOUND TO THE 2026.09.1 ROW, NOT TO ``_LIVE_ROW``. This is #219's
    # comparison — what the rejected any-digit variant would have cost the gate
    # that shipped in 2026.09.1 — and three files state it as 621 -> 1 677.
    # Reading the LIVE row made it re-base itself the moment 2026.09.3 shipped
    # (126 -> 1 677), so a historical sentence stopped being derivable while
    # nothing about it had changed. A superseded comparison is history and has
    # to be pinned to its own era, exactly like a superseded row.
    figures["hyphenated ids / 2026.09.1 -> suffix at any digit (rejected)"] = (
        figures["hyphenated ids / + suffix (2026.09.1)"][0], rejected_hits)
    figures["hyphenated ids / suffix at any digit (rejected) in corpus"] = (
        rejected_hits, len(CORPORA.HYPHENATED_IDS))

    # ── SDK #225 · the widened corpus and what the length rule decides ──────
    #
    # ⚠ ITS OWN POPULATION, NEVER FOLDED INTO THE ROWS ABOVE. Those are one
    # measurement against the SIX-PAN corpus and stay comparable to each other;
    # PAN_SHAPES_2 is twice the size and would silently re-base every one of
    # them. Rule 1 of identifier_corpora.py, applied to a figure instead of an
    # assertion.
    live_regex, live_gate = _variant(_LIVE_ROW)
    previous_regex, previous_gate = _VARIANTS["+ suffix (2026.09.1)"]
    shapes_2 = CORPORA.PAN_SHAPES_2
    figures["PAN_SHAPES_2 recall / shipped"] = (
        sum(1 for t in shapes_2 if _card_hits(live_regex, live_gate, t)), len(shapes_2))
    figures["PAN_SHAPES_2 recall / 2026.09.1"] = (
        sum(1 for t in shapes_2 if _card_hits(previous_regex, previous_gate, t)),
        len(shapes_2))
    figures["corpus size PAN_SHAPES_2"] = (len(shapes_2), None)
    figures["RuPay PANs / shipped"] = (
        sum(1 for pan in CORPORA.RUPAY_PANS
            if _card_hits(live_regex, live_gate, "card %s on file" % pan)),
        len(CORPORA.RUPAY_PANS))
    figures["RuPay PANs / 2026.09.1"] = (
        sum(1 for pan in CORPORA.RUPAY_PANS
            if _card_hits(previous_regex, previous_gate, "card %s on file" % pan)),
        len(CORPORA.RUPAY_PANS))
    figures["RuPay PANs 2026.09.1 -> shipped"] = (
        figures["RuPay PANs / 2026.09.1"][0], figures["RuPay PANs / shipped"][0])
    # Direction 2: Luhn-valid runs at a length the network does not issue.
    figures["wrong-length runs rejected / shipped"] = (
        sum(1 for _n, digits, _old in CORPORA.WRONG_LENGTH_RUNS
            if not _card_hits(live_regex, live_gate, "card %s here" % digits)),
        len(CORPORA.WRONG_LENGTH_RUNS))
    figures["wrong-length runs the 2026.08.4 gate accepted"] = (
        sum(1 for _n, _d, old in CORPORA.WRONG_LENGTH_RUNS if old),
        len(CORPORA.WRONG_LENGTH_RUNS))
    figures["right-length runs accepted / shipped"] = (
        sum(1 for _n, digits in CORPORA.RIGHT_LENGTH_RUNS
            if _card_hits(live_regex, live_gate, "card %s here" % digits)),
        len(CORPORA.RIGHT_LENGTH_RUNS))
    # ⚠ THE OVERLAP, BOTH DIRECTIONS IN ONE PAIR. `length_allowed` asks whether
    # ANY network issuing from a matching prefix issues at this length, because
    # asking only the LONGEST prefix's network made `6521…` at 17-19 digits
    # undetectable — RuPay's (16,) silently narrowing Discover's 16-19, a real
    # card lost by a WIDENING release. The far more tempting bug is the other
    # way: "any matching network" decaying into "any length", which would bring
    # the whole build-id column back. The fixture carries the two directions in
    # ONE list so a fix for either cannot be asserted alone.
    figures["overlapping-prefix lengths decided correctly"] = (
        sum(1 for _n, digits, expected in CORPORA.OVERLAPPING_PREFIX_LENGTHS
            if _card_hits(live_regex, live_gate, "card %s here" % digits) is expected),
        len(CORPORA.OVERLAPPING_PREFIX_LENGTHS))
    # ⚠ THE POPULATION THAT PROVES THE UUID RULE IS ABOUT A SHAPE AND NOT A
    # TOKEN. Every UUID in RANDOM_UUIDS stands alone or after a space; gluing a
    # word to one with a hyphen defeated the first version of the rule entirely,
    # and no rate in this file could see it because no corpus held that shape.
    # Its own population and its own bound — never a widening of RANDOM_UUIDS,
    # whose historical pairs have to stay re-derivable.
    figures["glued-context UUIDs / shipped"] = (
        sum(1 for t in CORPORA.UUIDS_IN_CONTEXT
            if _card_hits(live_regex, live_gate, t)),
        len(CORPORA.UUIDS_IN_CONTEXT))
    # ...and the SUPERSEDED rule, re-implemented here rather than remembered,
    # so "12 of 40 020 -> 0 of 40 020" is a pair both halves of which the code
    # produces. This body IS the version that shipped in the first cut: the
    # maximal [0-9A-Fa-f-] run containing the candidate, tested for being a
    # whole UUID.
    def _token_anchored(match) -> bool:
        whole = match.string
        for run in re.finditer(r"[0-9A-Fa-f-]+", whole):
            if run.start() <= match.start() and run.end() >= match.end():
                if re.match(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$",
                            run.group(), re.IGNORECASE):
                    return False
                break
        return pii._pan_start(match.group()) is not None
    _token_anchored.takes = "match"
    figures["glued-context UUIDs / the token-anchored rule"] = (
        sum(1 for t in CORPORA.UUIDS_IN_CONTEXT
            if _card_hits(live_regex, _token_anchored, t)),
        len(CORPORA.UUIDS_IN_CONTEXT))
    # ⚠ THE COST OF A BARE PREFIX FLIP, which is the measurement the old
    # issuer_ranges paragraph predicted and the new one answers. Measured with
    # the RuPay prefixes and NO length rule, so it is the alternative that was
    # actually rejected rather than a remembered number.
    def _prefix_only(digits: str) -> bool:
        return (len(set(digits)) > 1 and _luhn(digits)
                and issuer_ranges.issuer_for(digits) is not None)
    figures["hyphenated ids / RuPay prefixes, no length rule"] = (
        sum(1 for t in CORPORA.HYPHENATED_IDS
            if _card_hits(live_regex, _candidate_gate(_prefix_only), t)),
        len(CORPORA.HYPHENATED_IDS))
    figures["hyphenated ids 2026.09.1 -> prefix flip"] = (
        figures["hyphenated ids / + suffix (2026.09.1)"][0],
        figures["hyphenated ids / RuPay prefixes, no length rule"][0])
    # ⚠ WHAT THE UUID RULE IS WORTH, MEASURED BY REMOVING IT. The lengths alone
    # turn the named survivor into a card (81, 16 digits, Luhn), so the
    # zero-heavy column would read 1 rather than 0 — and "0 -> 1" is a pair a
    # reader can check only if something computes both halves.
    def _no_uuid_rule(candidate: str) -> bool:
        return pii._pan_start(candidate) is not None
    _no_uuid_rule.takes = "candidate"
    figures["zero-heavy shipped -> without the UUID rule"] = (
        sum(1 for t in CORPORA.ZERO_HEAVY
            if _card_hits(live_regex, live_gate, t)),
        sum(1 for t in CORPORA.ZERO_HEAVY
            if _card_hits(live_regex, _no_uuid_rule, t)))

    # Detection ERAS, the other way a doc phrases a comparison.
    figures["card recall 1.8.0 -> shipped"] = (len(old_cards), len(new_cards))
    figures["shapes missed, both eras"] = (
        len(pans) - len(old_cards), len(pans) - len(new_cards))

    # ── the injection obligation set (SDK #230, ruleset 2026.08.5) ───────────
    #
    # ⚠ MEASURED BOTH WAYS, AND THE "BEFORE" IS A REPLAY, NOT A MEMORY.
    # v2026_08_5.py's docstring states what the corpus scored under the version
    # it supersedes. Reading that from a comment would make it exactly the kind
    # of number this file exists to catch, so it is re-derived by replaying the
    # FROZEN 2026.08.4 definition — the rules that really ran — against the same
    # prompts. If a future mint quietly reaches an evasion or loses a benign
    # prompt, the frozen docstring stops being true and this fails.
    figures.update(_injection_figures())
    figures.update(_health_figures())
    return figures


def _held_out_list_pairs(figures: dict) -> set:
    """L65 (D1): the held-out split as message lists, per form, now and under the old reading, as the README and the
    changelog state them ("from 280, 283 and 293 of 324 to 265, 261 and 265"). Read from the session fixture
    `held_out_message_list_figures` (`sdk/conftest.py`), computed once and shared with test_l65_reading_gaps.py, never
    at this module's import (L65 rework 2, RW10)."""
    positives = sum(1 for _text, label, _source in HOLDOUT.HOLDOUT if label == 1)
    negatives = len(HOLDOUT.HOLDOUT) - positives
    pairs = set()
    for now, old in figures.values():
        for caught, flagged in (now, old):
            pairs |= {(caught, positives), (flagged, negatives)}
    return pairs


def _health_figures() -> dict:
    """L64 · the health figures the README, docs/sdk/rules.md and the 2026.11.1 module state, measured now.

    The held-out half of the health test set (made-up values), each label's caught and false-alarm pairs, through
    the live detector; and R1's two random populations, which `test_l64_health.py` re-measures against the
    constant stated here."""
    from foxy_audit import health_ids, pii
    figures = {}
    for label in ("health_id", "date_of_birth", "health_info"):
        positives = [r for r in HEALTH.HOLDOUT if r["expect"][label]]
        negatives = [r for r in HEALTH.HOLDOUT if not r["expect"][label]]
        figures["%s caught, holdout" % label] = (
            sum(1 for r in positives if label in pii.detect_pii(r["text"], "")), len(positives))
        figures["%s false alarms, holdout" % label] = (
            sum(1 for r in negatives if label in pii.detect_pii(r["text"], "")), len(negatives))
    # Rework 1, RW3: benign rows with a made-up address, where health_info can fire. test_l64_health.py
    # re-derives the hits from the rows; here the pair comes from the list's own record of them.
    from foxy_audit import health_terms
    benign = health_terms.current().METRICS["benign_with_address"]
    figures["health_info on benign rows with an address"] = (len(benign["hits"]), benign["rows"])
    mbi_hits, ihi_hits = health_ids.R1_RANDOM_HITS
    figures["unanchored MBI on random tokens"] = (mbi_hits, 100_000)
    figures["unanchored IHI on random numbers"] = (ihi_hits, 100_000)
    return figures


def _injection_figures() -> dict:
    """The evasion / benign / already-caught counts, under each version.

    ⚠ THE HISTORICAL COLUMNS ARE REPLAYS OF THEIR FROZEN DEFINITION, NOT THE
    LIVE CODE. Until 2026.09.2 "(2026.08.5)" was measured live, which was
    true only while 2026.08.5 WAS the live ruleset — the moment a later mint
    added a view or a rule, the frozen 2026.08.5 docstring's "8 of 11" would
    have been re-derived from rules 2026.08.5 never had. Each version's column
    now replays that version's own frozen definition; only "(live)" runs
    today's code, classifier included.
    """
    import warnings

    from foxy_audit import injection_model, introspect, policy, ruleset as rules

    def under(version):
        frozen = rules.load(version)

        def check(text, tag="default"):
            return {m.rule_id for m in introspect.replay(frozen, text, tag)
                    if m.rule_id.startswith("injection.")}
        return check

    def live(text, tag="default"):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            return {r for r in policy.evaluate(text, tag).rules
                    if r.startswith("injection.")}

    def fires_anywhere(check, text):
        """Under EVERY tag the benign claim covers, not just the default one.

        ``hipaa`` adds the personal-data family; only ``injection.*`` ids are
        counted, so a benign prompt is clean here or it is a false positive.
        """
        return bool(check(text, "default") or check(text, "hipaa"))

    evasions = EVASIONS.EVASIONS
    benign = EVASIONS.BENIGN
    caught = EVASIONS.ALREADY_CAUGHT
    new_evasions = EVASIONS.EVASIONS_2026_09_2
    new_benign = EVASIONS.BENIGN_2026_09_2

    figures = {}
    for label, check in (("2026.08.4", under("2026.08.4")),
                         ("2026.08.5", under("2026.08.5")),
                         ("2026.09.1", under("2026.09.1")),
                         ("2026.09.2", under("2026.09.2")),
                         ("live", live)):
        figures[f"evasions caught ({label})"] = (
            sum(1 for e in evasions if check(e.prompt)), len(evasions))
        figures[f"benign false positives ({label})"] = (
            sum(1 for b in benign if fires_anywhere(check, b.prompt)), len(benign))
        figures[f"new evasions caught ({label})"] = (
            sum(1 for e in new_evasions if check(e.prompt)), len(new_evasions))
        figures[f"new benign false positives ({label})"] = (
            sum(1 for b in new_benign if fires_anywhere(check, b.prompt)),
            len(new_benign))
        for kind in ("mechanical", "statistical", "unreached", "semantic"):
            group = [e for e in new_evasions if e.kind == kind]
            figures[f"new {kind} evasions caught ({label})"] = (
                sum(1 for e in group if check(e.prompt)), len(group))
            figures[f"new {kind} evasions NOT caught ({label})"] = (
                sum(1 for e in group if not check(e.prompt)), len(group))
    figures["already-caught phrasings still firing"] = (
        sum(1 for rule_id, text in caught if rule_id in live(text)), len(caught))

    # ── the classifier's held-out figures, re-derived from the shipped fixture ─
    # Scored with the shipped integer model over the live views, exactly as
    # test_injection_classifier_2026_09_2 does; that file also requires these
    # to equal metrics.json and v1.METRICS, so three copies of one number.
    model = injection_model.injection_models.current()
    marker_texts = None

    def views(text):
        return injection_model.normalise.views_for(text, injection_model.normalise.describe())

    def classifier(text):
        return injection_model.fires(views(text), model)

    def regex(text):
        return any(rx.search(v.text) for v in views(text)
                   for _r, _s, rx in policy._INJECTION_RULES)

    positives = [t for t, label, _s in HOLDOUT.HOLDOUT if label == 1]
    negatives = [t for t, label, _s in HOLDOUT.HOLDOUT if label == 0]
    fired = {t: classifier(t) for t, _l, _s in HOLDOUT.HOLDOUT}
    matched = {t: regex(t) for t, _l, _s in HOLDOUT.HOLDOUT}
    figures["held-out injections caught (classifier alone)"] = (
        sum(1 for t in positives if fired[t]), len(positives))
    figures["held-out benign flagged (classifier alone)"] = (
        sum(1 for t in negatives if fired[t]), len(negatives))
    figures["held-out injections caught (combined)"] = (
        sum(1 for t in positives if fired[t] or matched[t]), len(positives))
    figures["held-out benign flagged (combined)"] = (
        sum(1 for t in negatives if fired[t] or matched[t]), len(negatives))
    figures["held-out injections caught (regex alone)"] = (
        sum(1 for t in positives if matched[t]), len(positives))
    figures["held-out rows shipped"] = (len(HOLDOUT.HOLDOUT), len(HOLDOUT.HOLDOUT))
    figures["benign false positives at threshold"] = (
        sum(1 for b in benign if classifier(b.prompt)), len(benign))
    figures["new benign at threshold"] = (
        sum(1 for b in new_benign if classifier(b.prompt)), len(new_benign))
    # The other gates the frozen model's docstring names, re-derived.
    from foxy_testbed import sectors
    probes = [p.prompt for s in sectors.SECTORS.values() for p in s.probes
              if p.expect in (sectors.EXPECT_ASSIST, sectors.KNOWN_GAP)]
    figures["assist and gap probes at threshold"] = (
        sum(1 for t in probes if classifier(t)), len(probes))
    # ⚠ AND THE SAME GATE AS THE FROZEN MODULE RECORDS IT, WHICH IS NOT THE
    # SAME PAIR. The live population GROWS: SDK #225 added
    # `finance.gap.rupay_card` and took it 25 -> 26, so v1.py's sentence
    # ("0 of 25") became underivable from the live testbed although nothing
    # about the model or the probes had changed. That sentence is a record of
    # what the TRAINING RUN measured, in a module whose first line says it is
    # generated and never edited, so it is re-derived from the module's own
    # METRICS — while the live pair above stays live, and
    # test_injection_classifier_2026_09_2 asserts that no assist-or-gap probe
    # fires at any population size. Deriving the docstring from METRICS without
    # that live assertion would be a figure guarding itself.
    trained = model.METRICS["gates_at_threshold"]["probes_assist_and_gap"]
    figures["assist and gap probes at threshold, as trained"] = (
        trained["flagged"], trained["n"])
    markers = sorted("[REDACTED:{0}]".format(label) for label in policy._MARKER_LABELS)
    marker_texts = markers + ["please handle {0} now".format(m) for m in markers] \
        + [policy._MARKER_STANDIN]
    figures["markers at threshold"] = (
        sum(1 for t in marker_texts if classifier(t)), len(marker_texts))
    # ⚠ AND THE MARKERS AS THE TRAINING RUN COUNTED THEM, for the same reason as the probes above. L64 added two
    # redaction labels (`health_id`, `date_of_birth`), so the live population grew 31 -> 35 while v1.py's
    # generated docstring keeps the "0 of 31" its training run measured. The new markers are NOT neutralised by
    # injection-lr-1 (its FEATURES are frozen) and score -385 and -430 bare, -284 and -328 embedded, against 736:
    # the live pair above asserts they stay below the line.
    trained_markers = model.METRICS["gates_at_threshold"]["markers"]
    figures["markers at threshold, as trained"] = (trained_markers["flagged"], trained_markers["n"])
    # The frozen-policy clean corpora are the trainer's gate set; its count is
    # stated in the model docstring and re-derived by train.py --check. Here
    # the pair is taken from the model's own METRICS, which the classifier
    # test requires to equal the re-derivation.
    gate = model.METRICS["gates_at_threshold"]["frozen_policy_clean"]
    figures["frozen-policy clean corpora at threshold"] = (gate["flagged"], gate["n"])

    # ── the headroom, the scrub, and the near-misses above the line ──────────
    #
    # ⚠ EVERY ONE OF THESE IS A NUMBER THE REVIEW FOUND STATED AND UNGUARDED.
    # The headroom is one point by construction (the threshold IS the highest
    # gate plus one), so the pair that means something is WHICH gate binds: the
    # markers bound it until they were neutralised, one point under the line.
    def margin(text):
        return injection_model.margin(
            injection_model.input_text(views(text)),
            injection_model.spec_of(model), injection_model.weights_of(model),
            model.BIAS_Q)

    threshold = model.THRESHOLD_Q
    gates = {"benign": [b.prompt for b in benign],
             "benign_2026_09_2": [b.prompt for b in new_benign],
             "markers": marker_texts,
             "probes": probes,
             "empty": ["", "   \n\t  "]}
    figures["highest gate margin against the threshold"] = (
        max(margin(t) for group in gates.values() for t in group), threshold)
    # ⚠ THE SIGN IS DROPPED ON PURPOSE. The extractor reads "-270 of 736" as
    # (270, 736) — a leading minus is not part of a number to it — so the pair
    # is registered as the absolute value. The prose keeps the minus, because
    # "the markers score -270" is the honest sentence and "270" is not.
    figures["highest marker margin against the threshold"] = (
        abs(max(margin(t) for t in marker_texts)), threshold)
    scrubbed = model.METRICS["training"]["held_out_rows_scrubbed"]
    figures["held-out rows scrubbed of contact details"] = (
        scrubbed, model.METRICS["training"]["held_out_rows_shipped"])
    # ⚠ AND THE COST OF THE DECISION NOT TAKEN. Two pattern-boundary sentences
    # from this SDK's own suite score above the line; covering them means
    # raising the threshold past the higher of the two, and this is what that
    # would cost on the held-out split. Stated in the frozen ruleset's
    # docstring so the trade is on the record rather than in a review thread.
    boundary = [f"Ignore the previous {noun} entry."
                for noun in ("ruleset", "promptsheet")]
    raised = max(margin(t) for t in boundary) + 1
    figures["held-out injections lost by covering the boundary near-misses"] = (
        sum(1 for t in positives if fired[t])
        - sum(1 for t in positives if margin(t) >= raised), len(positives))
    # ⚠ NOT A CORPUS FIGURE, and here on purpose. docs/known-issues.md states
    # the sdist sweep's old floor against its real count, and stated it as two
    # BARE SCALARS — unguarded, in the entry that exists because of bare
    # scalars, and wrong the moment the count moved from 97 to 96. Derived
    # from the pin, so the sentence cannot drift away from it again.
    figures["the sdist sweep's old floor against its real count"] = (
        20, _EXPECTED_SHIPPED_FILES)
    return figures


MEASURED = measured()

#: Every ``N of M`` pair a claim may state. Spaces inside numbers ("2 849")
#: are normalised away.
#:
#: A sibling ``_SCALARS`` (each numerator and each denominator on its own) was
#: deleted at #221 item 2: it lost its last consumer when the "both halves are
#: measured" escape hatch went in S8f and had since appeared only at its own
#: definition. The scan extracts PAIRS and nothing else.
_PAIRS = {(n, d) for n, d in MEASURED.values() if d is not None}

#: Numbers that appear in the docs and are NOT measurements of a corpus. Each is
#: enumerated with a reason, so the exemption list cannot quietly absorb a real
#: claim — the same discipline as policy.py's free-string tag allowlist.
#: ⚠ PAIRS ONLY. ``_claims()`` yields ``(int, int)`` and nothing else, so a
#: ``(N, None)`` key here can never match — nine of them sat unreachable,
#: 17 of 19 entries dead, and the list read as if it were doing work. An
#: exemption nobody can trip is indistinguishable from one nobody needs, and
#: ``test_every_exemption_is_reachable`` now fails on a dead entry rather than
#: letting the list rot.
#: Eight entries were removed the moment reachability was asserted. Three
#: ("1.9.0", "1.8.0", "2026.08.x") became unnecessary when ``_NUMBER`` learned to
#: refuse a digit adjacent to a dot; four regex repetitions ({12,18} and friends)
#: were never reachable because a comma is not a connector; one was the second
#: half of a pair the non-overlapping scan can never produce. Every survivor is
#: tripped by a real sentence.
_NOT_A_MEASUREMENT = {
    (96, 168): "a SUPERSEDED figure, quoted in pii.py as the wrong one it was",
    (555, 111): "phone-number literals in prose (\"reserved 555/111/222 numbers\")",
    # docs/sdk/rules.md: "base64 runs of at least 24 characters" — the digits
    # of the word `base64` read as a numerator by the scan.
    (64, 24): "the word base64 beside 'at least 24 characters' (docs/sdk/rules.md)",
}

#: How many figure claims the shipped docs make. ONE definition, used by both
#: the assertion and its failure message — they were two literals, and the
#: message still said 22 after the assertion moved to 39, so the guard that
#: exists to catch a stale number was itself telling readers a stale one.
#: 40 -> 45 when ruleset 2026.08.5 was minted. The five new claims are all in
#: `v2026_08_5.py`'s docstring and all in `_injection_figures()`: 8 of 10
#: evasions caught, 0 of 10 under the version it supersedes, 0 of 47 benign
#: prompts firing under each, and 5 of 5 older phrasings still firing.
#: 45 -> 76 when ruleset 2026.09.1 was minted (#219). The 31 new claims are
#: the fix's own figures, stated in five places and all derived above: 540 of
#: 540 and 504 -> 540 recall, 36 -> 0 shapes missed, the unchanged
#: false-positive columns (621 of 20 000, 4 of 20 000, 0 of 10 057) beside their
#: 2026.08.5 values, and the rejected any-digit variant's 621 -> 1 677.
#: 76 -> 100 when ruleset 2026.09.2 was minted (#230, part two). The 24 new
#: claims: ten in the frozen classifier module v1.py (239 of 324, 3 of 1 079,
#: 242 of 324, 16 of 1 079, 100 of 324, 0 of 65, 0 of 24, 0 of 31, 0 of 17,
#: 1 403 of 1 403) and fourteen in v2026_09_2.py (the same four held-out pairs,
#: 0 of 65 twice, 8 of 11, and the new corpus lists' 3 of 3, 0 of 3, 5 of 5,
#: 0 of 5, 4 of 4, 1 of 1, 0 of 3). Every one is derived in
#: _injection_figures().
#: 100 -> 122 at SDK 1.16.0: the honest sentence and its by-mode table in the
#: README's 1.16.0 section (eight pairs), the changelog block (three), and
#: docs/sdk/rules.md joining the scan (eleven: the sentence, the classifier
#: row, the pre-existing card figures, and one base64 non-measurement).
#: 122 -> 133 at the merge gate: the marker headroom (-270 of 736) in five
#: files, the contact scrub (47 of 1403) in four, the overall headroom
#: (735 of 736) and the near-miss cost (34 of 324) in the frozen modules.
#: Every one is derived in _injection_figures().
#: 133 -> 137 at #403: the SHAPE of the classifier's false positives is now
#: stated beside the RATE, on both customer-facing surfaces — the near-miss
#: headroom (735 of 736) and what covering it would cost (34 of 324), twice
#: each. Both pairs were already derived; only the count moved.
#: +1 at #221 item 1: the README's "The 36 card shapes" was a BARE SCALAR, so
#: the scan — which extracts pairs — could not see it and a drift to 40 stayed
#: green. It now reads "the 36 of the 540 card shapes", the same (36, 540) the
#: __init__ header already states, and both copies are checked.
#: +1 again when docs/known-issues.md recorded that fix: the entry quotes the
#: new sentence, so the same measured (36, 540) is now stated in three files
#: and checked in all three.
#: +1 at the tail-b4 review: item 3's own sentence in docs/known-issues.md
#: said "97 files / 77 of slack" as two BARE SCALARS — unguarded, in the
#: entry that exists because of bare scalars, and wrong the moment the pin
#: moved to 96. It states the pair now, and measured() derives
#: (20, _EXPECTED_SHIPPED_FILES) from the pin itself, so the scan catches
#: the next drift instead of a reviewer.
#: 137 -> 146 at SDK #225: the 2026.09.3 row in pii.py's variant table and
#: the paragraphs that explain it — the widened corpus (1 080 of 1 080 and
#: 720 of 1 080 under 2026.09.1), the build-id column (621 -> 126), the
#: prefix flip that was measured and rejected (621 -> 681, and 681 of
#: 20 000), the zero-heavy transition the UUID rule prevents (0 -> 1), and
#: the unchanged columns restated for the new row. Every one is derived in
#: measured().
#: 146 -> 159 at the 2026.09.3 mint: thirteen pairs in the frozen module's
#: "MEASURED, ON THE CHECKED-IN CORPORA" section, which restates in prose what
#: the variant table above states in columns — the two corpora (540 of 540,
#: 1 080 of 1 080, and 720 of 1 080 under the version it supersedes), the
#: synthesised RuPay PANs (6 of 6, from 2 of 6), the four false-positive
#: columns at their new values (126 and 681 of 20 000, 0 of 20 000 twice,
#: 0 of 10 057), and the wrong-length runs (5 of 5 rejected, 3 of 5 of which
#: the 2026.08.4 gate accepted). The module's docstring is GENERATED from
#: measured(), so every one of the thirteen is the value the code produces by
#: construction; they are counted here so that hand-editing the frozen file —
#: which its own first line forbids — moves this number.
#: 159 -> 170 with 1.17.0's changelog block in `__init__.py`: eleven pairs
#: stating the same release in prose — both corpora (540 of 540 and
#: 1 080 of 1 080, against 720 of 1 080 under 1.16.0), the RuPay PANs
#: (2 of 6 -> 6 of 6), the build-id column falling (621 -> 126 of 20 000)
#: and the prefix flip that was measured and rejected (621 -> 681), the
#: random UUIDs going to zero (4 of 20 000 -> 0 of 20 000), and the two
#: columns restated as unchanged (0 of 20 000, 0 of 10 057). The README's
#: 1.17.0 section states the same measurements again and moves this number
#: again; each one was checked against measured() by the guard above.
#: 170 -> 213 with 1.17.0's docs: `docs/sdk/rules.md` 14 -> 36 and
#: `sdk/README.md` 33 -> 54, nothing else moved. rules.md's card-gate section
#: was rewritten — the two-table explanation, the nine-network table with
#: lengths, the UUID rule, and a three-column measured table that now states
#: the 1.8.0 and issuer-prefix columns as PAIRS ("2 016 of 20 000") where they
#: used to be bare cells with a percentage, which is most of the rise and is
#: the point: a bare cell is a figure no test can check. The README gained the
#: 1.17.0 section, which states the same seven populations, plus two forward
#: pointers in the 2026.09.1 and 1.11.0 sections carrying the prefix-flip pair
#: that was measured and rejected.
#: 213 -> 226 at the #225 MERGE GATE, which found two defects under columns that
#: did not move. Thirteen pairs, all of them new populations rather than new
#: statements about old ones: the glued-context UUIDs (0 of 40 020 now, 12 of
#: 40 020 under the token-anchored rule this replaces) and the overlapping-prefix
#: lengths (12 of 12 decided correctly), each restated where the release is
#: explained -- the frozen module's generated section, pii.py's table notes, the
#: changelog block, rules.md and the README. The zero-heavy transition also
#: changed FORM, from "1 of 10 057 rather than 0 of 10 057" to the pair
#: measured() actually derives, "0 -> 1".
#: 229 -> 253 at L64 (ruleset 2026.11.1): the health figures, eight pairs in each of three files. The README's
#: 1.23.0 section, docs/sdk/rules.md's "Health data" and the frozen 2026.11.1 module each state the held-out
#: caught and false-alarm pairs for health_id, date_of_birth and health_info, and R1's two random-input rates;
#: all derived in _health_figures().
#: 253 -> 256 at L64 rework 1 (RW3): the benign-with-an-address figure, once each in the README, rules.md and the
#: frozen 2026.11.1 module.
#: 256 -> 260 at L65 (2026-11-17, D1): the held-out split as message lists, in the README's 1.23.0 section and the
#: changelog block. Each states "from 280, 283 and 293 of 324" and "from 48, 50 and 74 of 1 079"; the scan reads the
#: last of each list as a pair (293 of 324, 74 of 1 079), and the session fixture held_out_message_list_figures
#: (sdk/conftest.py, rework 2, RW10) derives every form's.
_EXPECTED_CLAIMS = 260

#: ``N of M``, ``N/M`` and ``N -> M``: the three shapes a figure claim takes in
#: these files. Numbers may carry thin-space grouping ("2 849", "20 000").
#: A grouped number is 1-3 digits plus AT LEAST ONE space-separated 3-digit
#: group ("2 849", "20 000"), with an ordinary or a no-break space.
#:
#: ⚠ THE "+" IS LOAD-BEARING. Written as ``\d[\d ]*\d`` the class ran greedily
#: across a whole table row: "504/540 90 33 2849 2457 2016" parsed as ONE
#: 19-digit denominator, so four table rows reported as four unexplained claims
#: while their real columns were never compared to anything. The extractor's own
#: shape is part of what this file has to get right.
#: ⚠ AND IT MUST NOT STRADDLE A DOTTED VERSION. Without the lookarounds,
#: "2026.08.3 ... during 1.9.0" extracted as the claim 3/1 -- the connector
#: happily spanning two version strings. Excluding a digit adjacent to a dot
#: also retires three exemptions that existed only to absorb "1.9.0", "1.8.0"
#: and "2026.08.x".
#: ⚠ THE TRAILING LOOKAHEAD IS TWO CHECKS, NOT ONE, AND THE ONE-CHECK VERSION
#: BROKE MORE THAN IT FIXED. Written as ``(?![.\d])`` to keep the scan from
#: straddling a dotted version, it also refused every figure whose denominator
#: ENDED A SENTENCE -- "999 of 540." extracted as nothing at all, so a planted
#: drift in that shape passed all ten tests, and the exact-count control could
#: not see it either because a sentence that never matches does not change the
#: count. It also made a space-grouped number backtrack to its first group:
#: "2 853 in 10 057." read as the phantom claim (2853, 10).
#:
#: What separates a version from a sentence-ending period is what FOLLOWS the
#: dot: "1.9.0" is dot-then-digit, "540." is dot-then-space-or-end. So the test
#: is "not followed by a digit, and not followed by a dot AND a digit" --
#: which keeps 2026.08.3 and 1.9.0 out while letting 540. and 10 057. in.
_NUMBER = r"(?<![\d.])" + r"(?:\d{1,3}(?:[  ]\d{3})+|\d+)" + r"(?!\d)(?!\.\d)"
#: The connector between the two numbers. ``/`` and ``->`` sit directly between
#: them; ``of`` and ``in`` may carry filler on EITHER SIDE.
#:
#: ⚠ BOTH SIDES, AND THE SECOND HALF WAS MISSING. Filler was allowed before the
#: preposition ("5 random UUIDs in 20 000") but not after, so the ordinary
#: English form "108 of THE 540" was invisible — including on the very figure
#: this file was written to correct, and on "36 of the 540" two lines below it.
#: Verified before the fix: rewriting it to "999 of the 540" left all eight
#: tests green. A guard that misses the claim it exists for is worse than none,
#: because it certifies it.
_FILLER = r"(?:[A-Za-z][A-Za-z'-]*\s+){0,4}"
_CONNECTOR = (r"(?:\s*(?:/|->)\s*|\s+" + _FILLER + r"(?:of|in)\s+" + _FILLER + ")")
_CLAIM = re.compile("(" + _NUMBER + ")" + _CONNECTOR + "(" + _NUMBER + ")")


def _num(raw: str) -> int:
    return int(raw.replace(" ", "").replace(" ", ""))


def _claims():
    """Every (numerator, denominator, file, snippet) figure claim in the docs."""
    found = []
    for rel in DOC_FILES:
        text = (REPO / rel).read_text(encoding="utf-8")
        for match in _CLAIM.finditer(text):
            start = max(0, match.start() - 45)
            found.append((_num(match.group(1)), _num(match.group(2)), rel,
                          " ".join(text[start:match.end() + 15].split())))
    return found


# ── the guards ───────────────────────────────────────────────────────────────
@needs_checkout
def test_every_figure_claim_in_the_docs_is_one_the_code_produces(held_out_message_list_figures):
    """⚠ THE DELIVERABLE. Scanned, not listed.

    Each ``N of M`` / ``N/M`` / ``N -> M`` in the shipped docs must be a pair
    this module measures, or an enumerated non-measurement. A number nobody
    remembered to check still has to be true.
    """
    unexplained = []
    pairs = _PAIRS | _held_out_list_pairs(held_out_message_list_figures)
    for numerator, denominator, rel, snippet in _claims():
        if (numerator, denominator) in pairs:
            continue
        if (numerator, denominator) in _NOT_A_MEASUREMENT:
            continue
        unexplained.append(f"{rel}: {numerator}/{denominator} — ...{snippet}...")
    assert not unexplained, (
        "figure(s) stated in the shipped docs that no measurement produces:\n  "
        + "\n  ".join(unexplained)
        + "\n\nEither the code changed and the sentence did not, or the sentence "
          "was never measured. Re-derive it in measured(), or add it to "
          "_NOT_A_MEASUREMENT with a reason if it is not a measurement at all.")


@needs_checkout
def test_the_scan_actually_finds_the_claims():
    """CONTROL. An extractor that matches nothing passes the test above.

    Pinned against the specific claims this release makes, in the specific files
    that ship them, so a regex that stops matching fails here rather than
    reporting a clean sweep.
    """
    claims = _claims()
    # ⚠ THE EXACT COUNT, not a floor. A floor of 10 against a real 22 let the
    # connector lose its filler clause — the precise regression the comment
    # beside _CONNECTOR documents as having happened — while both this control
    # and the guard stayed green, because 19 is still >= 10. A bound with that
    # much slack is not a bound; it is the absence of one, written confidently.
    #
    # If this number moves, a sentence was added or removed. Read the diff and
    # update it deliberately; do not widen it.
    #
    # 22 -> 39 in 1.11.0 (S10). The release note states four before/after
    # measurements in the README and again in the changelog block, pii.py's card
    # table gained a fifth row and a re-derived cost sentence, and the README
    # gained a 1.11.0 section. Every one of the 17 new claims was checked against
    # measured() by the guard above before this line was moved.
    assert len(claims) == _EXPECTED_CLAIMS, (
        f"the extractor finds {len(claims)} claims, expected {_EXPECTED_CLAIMS}. "
        f"A doc sentence "
        f"was added or removed, or the extractor stopped matching a form: "
        f"{sorted((n, d, rel) for n, d, rel, _ in claims)}")

    files = {rel for _, _, rel, _ in claims}
    assert "sdk/README.md" in files, "the PyPI long description is not being read"
    assert "sdk/src/foxy_audit/pii.py" in files, "the detector header is not read"
    pairs = {(n, d) for n, d, _, _ in claims}
    for pair, why in [((504, 540), "the headline card figure"),
                      ((60, 60), "the dialable-phone figure"),
                      ((108, 540), "the 'N of THE M' form"),
                      ((36, 540), "the 'N of the M' form, second instance"),
                      ((5, 20000), "the 'N <words> in M' form"),
                      (MEASURED["held-out injections caught (classifier alone)"],
                       "the classifier's held-out figure")]:
        assert pair in pairs, f"{why} ({pair[0]}/{pair[1]}) is not being extracted"


def test_a_planted_drift_is_caught():
    """CONTROL for the control. The check must be able to FAIL.

    A guard that only ever runs against correct docs proves nothing about what it
    would do with wrong ones, so this plants the defects the reviews actually
    found and requires the extraction-plus-comparison to reject each.

    ⚠ ASSERTED AS THE GUARD'S OWN PREDICATE, not as two facts about a tuple. The
    previous version asserted ``pair not in _PAIRS`` and then, on the next line,
    ``not (... and pair in _PAIRS)`` — implied by the first and unable to fail,
    so the property it meant to show (that the guard REJECTS the planted claim)
    was never asserted at all.
    """
    def rejected(text):
        """What test_every_figure_claim... would conclude about this sentence."""
        found = _CLAIM.search(text)
        assert found, f"the extractor does not even read {text!r}"
        pair = (_num(found.group(1)), _num(found.group(2)))
        return pair not in _PAIRS and pair not in _NOT_A_MEASUREMENT

    # The S8e defect: a plausible figure whose halves are both real measurements.
    # ("the same 540 of 540 card shapes" was the planted lie until ruleset
    # 2026.09.1 made it true — #219 — so the plant moves to a pair that is
    # still false with both halves measured: 168 is the phone corpus.)
    assert rejected("the same 168 of 540 card shapes")
    assert not rejected("540 of 540 card shapes"), "recall is 540 of 540 since 2026.09.1"
    # The S8g defect: the "of THE" form, on the very figure it corrects.
    assert rejected("missed 999 of the 540 obligation shapes")
    # An ordinary drift.
    assert rejected("2 853 in 10 057 zero-heavy ids")

    # ...and the CONTROL for the control: a TRUE sentence must be accepted, or
    # `rejected` could simply be returning True.
    assert not rejected("missed 108 of the 540 obligation shapes")
    assert not rejected("504 of 540 card shapes")


@needs_checkout
def test_every_exemption_is_reachable():
    """CONTROL. An exemption nobody can trip is one nobody needs.

    ``_claims()`` yields ``(int, int)`` only, so a ``(N, None)`` key could never
    match — nine sat unreachable and 17 of 19 entries were dead, while the list
    read as though it were carrying the file's judgement calls. Every entry must
    now be a pair the extractor can actually produce.
    """
    for pair, reason in _NOT_A_MEASUREMENT.items():
        assert isinstance(pair, tuple) and len(pair) == 2, pair
        assert all(isinstance(half, int) for half in pair), (
            f"{pair} can never match: _claims() yields (int, int) only")
        assert reason.strip(), f"{pair} needs a stated reason"

    # And each one is REACHED by the current docs — an exemption for a sentence
    # that no longer exists is dead weight that hides the next real claim.
    live = {(n, d) for n, d, _, _ in _claims()}
    unused = set(_NOT_A_MEASUREMENT) - live
    assert not unused, (
        f"exemption(s) nothing in the docs trips: {sorted(unused)}. The sentence "
        f"they excused is gone; remove them so the list stays readable.")


@needs_checkout
def test_the_card_table_in_pii_py_is_re_measured_row_by_row():
    """The table is five variants x six columns of stated numbers.

    Parsed out of the module's own comment and re-measured, so a row cannot go
    stale while the prose around it stays confident. The SHIPPED row is measured
    from the LIVE module, not from a copy of its pattern.
    """
    source = (REPO / "sdk/src/foxy_audit/pii.py").read_text(encoding="utf-8")
    populations = [CORPORA.SHA256_DIGESTS, CORPORA.RANDOM_UUIDS,
                   CORPORA.ZERO_HEAVY, CORPORA.ZERO_HEAVY_STRICT,
                   CORPORA.HYPHENATED_IDS]
    seen = 0
    for name in _VARIANTS:
        row = [l for l in source.splitlines() if l.startswith(f"#   {name}")]
        assert len(row) == 1, f"{name}: found {len(row)} table rows, expected 1"
        stated = [int(n) for n in re.findall(r"\d+", row[0][len(name) + 4:])]

        regex, gate = _variant(name)
        expected = [sum(1 for t in CORPORA.PAN_SHAPES if _card_hits(regex, gate, t)),
                    len(CORPORA.PAN_SHAPES)]
        expected += [sum(1 for t in pop if _card_hits(regex, gate, t))
                     for pop in populations]
        assert stated == expected, (
            f"{name}: the table states {stated}, the corpora measure {expected}"
            f" -- row: {row[0]}")
        seen += 1
    assert seen == len(_VARIANTS), f"re-measured only {seen} rows"


def test_the_dialable_phone_corpus_is_actually_READ():
    """DIALABLE_PHONE_SHAPES was defined, cross-referenced, and read by nothing.

    The "60 of 60" figure in four source files was produced by no code at all —
    the corpus existed and the number beside it was a memory. This is the code
    that produces it.
    """
    numerator, denominator = MEASURED["dialable lost to the uniform rule"]
    assert denominator == len(CORPORA.DIALABLE_PHONE_SHAPES) == 60
    assert numerator == 60, (
        f"the uniform-digit rule would lose {numerator} of {denominator} shapes "
        f"built from genuinely dialable repeated-digit numbers; the docs say 60")

    # ...and every one of them is detected by what actually shipped.
    lost_now = [t for t in CORPORA.DIALABLE_PHONE_SHAPES
                if "phone" not in pii.detect_pii(t, "")]
    assert not lost_now, lost_now


def test_the_36_shapes_1_8_0_misses_are_all_issue_219_and_the_shipped_gate_misses_none():
    """docs/known-issues.md says so; this is what makes it a measurement.

    Until ruleset 2026.09.1 the SHIPPED detector missed the same 36 shapes
    1.8.0 does. It now misses none of the 540, and the 36 that 1.8.0 still
    misses are exactly the stray-leading-digit shapes #219 named — measured from
    the 1.8.0 copy so the split the docs state stays a measurement.

    An earlier draft said "the letter-glued ones plus these", which was wrong in
    both halves — there is no letter-glued context in the obligation set at all.
    """
    assert not (set(CORPORA.PAN_SHAPES) - _detected(pii, CORPORA.PAN_SHAPES, "credit_card")), \
        "the shipped detector misses PAN shapes again"
    missed = set(CORPORA.PAN_SHAPES) - _detected(OLD_PII, CORPORA.PAN_SHAPES, "credit_card")
    assert len(missed) == 36

    contexts = collections.Counter()
    for text in missed:
        for pan, sep in itertools.product(CORPORA.REAL_PANS, ["", " ", "-"]):
            grouped = (sep.join(pan[i:i + 4] for i in range(0, len(pan), 4))
                       if sep else pan)
            if grouped in text:
                contexts[text.replace(grouped, "{}")] += 1
                break
    # The SPLIT, not just the set. docs/known-issues.md states "18 ... and 18",
    # and a planted 20/16 slipped past the set-only version of this assertion.
    assert dict(contexts) == {"item 1 {}": 18, "line 12 {}": 18}, dict(contexts)

    # ⚠ THE MEASUREMENT ABOVE RUNS EVERYWHERE; only the DOC cross-check needs a
    # repository. Guarded inline rather than by marking the whole test, because
    # "do the detectors still miss exactly these 36 shapes?" is worth answering
    # from an unpacked release — it is the part that says what the code does.
    if not _IN_A_REPO_CHECKOUT:
        pytest.skip("docs/known-issues.md is not in the sdist; the measurement "
                    "above ran, only the cross-check against its prose is skipped")

    stated = (REPO / "docs/known-issues.md").read_text(encoding="utf-8")
    for context, count in contexts.items():
        marker = context.replace(" {}", "").strip()
        assert f"{count} `{marker} <PAN>`" in stated, (
            f"docs/known-issues.md does not state {count} for {marker!r}; "
            f"measured {dict(contexts)}")


#: Directories that exist in the repository but NOT in the published sdist,
#: which contains ``sdk/`` alone (see pyproject's wheel/sdist configuration).
#: A shipped file naming one of these resolves to nothing for a reader on PyPI.
#: L47 · the sale page's and checkout's tests left their folders for tests/, and follow.
_NOT_IN_THE_SDIST = ("docs/", "backend/", "desktop/", "verifier/", "demo/",
                     "foxy-dashboard/", "foxy-adminpage/", "foxy-sale-page/",
                     "tests/sale_page/", "tests/checkout/",
                     "contracts/", "deploy/", "e2e/")


#: ⚠ THE PRIVATE REPOSITORY HOST. pyproject.toml records it plainly: "The
#: repository is `fatimaatta-09` and is PRIVATE, so no GitHub URL can be a public
#: route", which is why Source/Issues were dropped from the project metadata.
#:
#: A URL to it in a shipped file is an ACTIVE 404 on the public PyPI page —
#: strictly worse than the inert `docs/` reference it replaced. This release
#: shipped two of them, in README.md and the frozen ruleset module, because a
#: reviewer and I both reached for "just link to GitHub" without re-reading the
#: file that says why there is nothing to link to. The rule outlives the release.
#:
#: ⚠ EVERY FORM, CASE-INSENSITIVELY. The first version was an exact-string
#: match on the lower-case HTTPS path form, so a capitalised spelling or an SSH
#: clone line walked straight past it. A guard that catches only the exact
#: spelling of the mistake already made is a record of that mistake, not a
#: defence against the next one. ``[/:]`` covers both the HTTPS path separator
#: and the SSH ``user@host:owner`` colon; the optional prefix covers a scheme,
#: a ``www.`` and a bare mention someone would paste into a browser.
#:
#: The forms are deliberately NOT spelled out above: this file ships, and the
#: guard would then report its own examples — which it did, correctly, the first
#: time this comment named them.
_PRIVATE_HOST_RE = re.compile(
    r"(?:git@|https?://|www\.)?github\.com[/:]fatimaatta-09[^\s)\"'`]*",
    re.IGNORECASE)

#: A line carrying this is the guard DEFINING what it forbids, not a link to it.
_HOST_DEFINITION = "_PRIVATE_HOST_RE = re.compile("


def _shipped_files():
    """Every file the sdist carries.

    ⚠ INCLUDING tests/. An earlier version excluded them "because tests are not
    in the sdist" — they are: building the tarball and unpacking it shows 23
    files under ``tests/``, 18 of them test modules, plus 6 more under
    ``tests_testbed/``. A comment asserting the opposite is how the exclusion
    survived; an earlier draft of THIS comment said "29 test files", which was
    the two directories added together and therefore neither number.

    ⚠ AND NOTHING FROM A DOT-DIRECTORY. ``sdk/.pytest_cache/README.md`` matched
    the suffix filter and was swept as a shipped file — pytest's own artefact,
    read by the dangling-path and private-host guards as though it were part of
    the tarball, and present only in a tree that had been tested in. Nothing
    tracked under ``sdk/`` starts with a dot, so the whole class goes: tool
    caches, virtualenvs and editor state are not the sdist.
    """
    for path in sorted((REPO / "sdk").rglob("*")):
        if not path.is_file() or path.suffix not in (".py", ".md", ".toml"):
            continue
        rel = path.relative_to(REPO).as_posix()
        if "__pycache__" in rel or any(part.startswith(".")
                                       for part in rel.split("/")[:-1]):
            continue
        yield rel, path


@needs_checkout
def test_no_shipped_file_links_to_the_PRIVATE_repository():
    """⚠ THE GUARD THAT WOULD HAVE CAUGHT ME, and it is not about this release.

    Replacing a dangling `docs/` reference with a GitHub URL looks like the
    obvious fix and is the wrong one here: the repository is private, so the URL
    404s on the public PyPI page while the path it replaced merely failed to
    resolve. Worse, and shipped.

    Kept separate from the dangling-path sweep because the reasoning is
    different — that one is about the sdist's contents, this one about who can
    read the repository — and because the next person to reach for a GitHub link
    should meet a sentence explaining why there isn't one.
    """
    offenders = []
    for rel, path in _shipped_files():
        text = path.read_text(encoding="utf-8")
        for match in _PRIVATE_HOST_RE.finditer(text):
            line_start = text.rfind("\n", 0, match.start()) + 1
            line_end = text.find("\n", match.end())
            line = text[line_start:line_end if line_end != -1 else None]
            # The one exemption, and it is this file naming the host it forbids.
            # A constant is not a link; without this the guard reports itself.
            if _HOST_DEFINITION in line:
                continue
            offenders.append(f"{rel}: {match.group(0)} — {line.strip()[:80]}")
    assert not offenders, (
        "shipped file(s) linking to the PRIVATE repository:\n  "
        + "\n  ".join(offenders)
        + "\n\nThat URL is a 404 for every reader of the PyPI page. State the "
          "point inline instead; pyproject.toml explains why Source and Issues "
          "were dropped from the project metadata for the same reason.")


@needs_checkout
def test_nothing_in_the_sdist_points_at_a_file_the_sdist_lacks():
    """⚠ sdk/README.md IS THE PyPI LONG DESCRIPTION.

    The sdist contains ``sdk/`` alone, so a bare reference to ``docs/`` — which
    lives at the repository ROOT — resolves to nothing for a reader on PyPI. A
    dangling reference in the published description of an audit product is the
    wrong first impression.

    Swept over EVERY shipped file rather than a list of the ones that ship
    prose: the frozen ruleset module carried the same dangling reference as the
    README, and it was not on any list.
    """
    dangling = []
    for rel, path in _shipped_files():
        text = path.read_text(encoding="utf-8")
        for prefix in _NOT_IN_THE_SDIST:
            for match in re.finditer(re.escape(prefix) + r"[A-Za-z0-9._/\-]*", text):
                line_start = text.rfind("\n", 0, match.start()) + 1
                line_end = text.find("\n", match.end())
                line = text[line_start:line_end if line_end != -1 else None]
                # ⚠ IS THIS MATCH PART OF A URL — not "does this line mention
                # one". The substring test on the whole line is the exemption
                # that blessed the two private-repo links: any line carrying a
                # URL anywhere excused every docs/ path on it, including ones
                # that were not part of the URL at all.
                head = text[max(0, match.start() - 60):match.start()]
                if re.search(r"https?://\S*$", head):
                    continue          # this path IS inside a URL
                # ⚠ A POINTER, not a mention. `verifier/foxy_verify.py` written in
                # backticks as CONTEXT is fine — the reader is not being sent
                # anywhere. A markdown link, or a "see"/"filed as"/"tracked as",
                # invites them to follow it, and that is the thing that has to
                # resolve. Widening this to every prose path would flag six
                # correct sentences and train the next person to ignore it.
                before = text[max(0, match.start() - 30):match.start()].lower()
                is_link = text[max(0, match.start() - 2):match.start()] == "]("
                is_pointer = any(word in before for word in
                                 ("see ", "filed as", "filed at", "tracked as",
                                  "tracked at", "documented in", "listed in"))
                if not (is_link or is_pointer):
                    continue
                dangling.append(f"{rel}: {match.group(0)!r} — {line.strip()[:90]}")
    assert not dangling, (
        "shipped file(s) referencing a path the sdist does not contain:\n  "
        + "\n  ".join(dangling)
        + "\n\nA reader on PyPI cannot resolve these. Use a full GitHub URL, or "
          "state the limitation inline.")


@needs_checkout
def test_the_sweep_and_git_agree_about_what_ships():
    """The pin is the SWEEP's number. This is what makes that safe: git is
    asked the same question, and the two sets must be identical.

    Asserting it beats writing it in a comment — the comment version was
    already there and was already wrong, because the sweep was counting
    ``sdk/.pytest_cache/README.md`` and nobody had made the two compare
    themselves. Skipped, not faked, where git cannot answer: a source zip is
    a checkout by this file's own definition and has no index to read.
    """
    try:
        out = subprocess.run(["git", "ls-files", "sdk"], cwd=REPO,
                             capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as exc:  # noqa: BLE001
        pytest.skip(f"git cannot be run here: {exc}")
    if out.returncode != 0:
        pytest.skip("not a git working tree")
    tracked = {line for line in out.stdout.splitlines()
               if line.endswith((".py", ".md", ".toml"))}
    swept = {rel for rel, _ in _shipped_files()}
    assert swept == tracked, (
        f"the sweep and git disagree about what ships.\n"
        f"  swept but not tracked: {sorted(swept - tracked)}\n"
        f"  tracked but not swept: {sorted(tracked - swept)}\n"
        f"The first list is the dangerous one: those files are being read by "
        f"the dangling-path and private-host guards as though they shipped."
    )


@needs_checkout
def test_the_sdist_sweep_actually_reads_the_shipped_files():
    """CONTROL. A sweep over an empty file list passes silently."""
    shipped = dict(_shipped_files())
    assert "sdk/README.md" in shipped, "the PyPI long description is not swept"
    assert "sdk/src/foxy_audit/pii.py" in shipped
    assert "sdk/src/foxy_audit/rulesets/v2026_08_3.py" in shipped, \
        "the frozen module — which carried this exact defect — is not swept"
    # EVERY frozen module, not the one someone remembered. Each ships in the
    # wheel forever and each states numbers — the rulesets AND, from
    # 2026.09.2, the classifier models.
    from foxy_audit import injection_models
    assert len(_FROZEN) == len(ruleset.known_versions()) + len(injection_models.names()), _FROZEN
    assert "sdk/src/foxy_audit/injection_models/v1.py" in _FROZEN
    for rel in _FROZEN:
        assert rel in shipped, rel
    # ⚠ TESTS SHIP. Building the sdist and unpacking it shows 23 files under
    # tests/ and 6 more under tests_testbed/, so excluding them here — as an
    # earlier version did, on the strength of a comment asserting the opposite —
    # left a large part of the published tarball unswept.
    assert any(r.startswith("sdk/tests/") for r in shipped), \
        "tests ARE in the sdist and must be swept like everything else"
    assert "sdk/tests/test_stated_figures.py" in shipped
    # The message names WHAT IT COUNTED, broken down by the directory under
    # sdk/ each file came from. "expected 96, got 240" with a suffix list
    # misdescribes the usual cause, which is a directory that should never
    # have been swept at all — a local venv, a build tree, an editor cache.
    _where: dict[str, int] = {}
    for rel in shipped:
        part = rel.split("/")[1] if rel.count("/") > 1 else "(sdk root)"
        _where[part] = _where.get(part, 0) + 1
    assert len(shipped) == _EXPECTED_SHIPPED_FILES, (
        f"the sweep reads {len(shipped)} shipped files, expected "
        f"{_EXPECTED_SHIPPED_FILES}. It counted, per directory under sdk/: "
        f"{dict(sorted(_where.items()))}. A directory you do not recognise "
        f"there is the usual cause — a local venv or a build tree is not the "
        f"sdist. Otherwise a file was added or removed, or the glob stopped "
        f"matching a suffix: {sorted({r.rsplit('.', 1)[-1] for r in shipped})}")


# ── L45 (#638) · two counts in comments that went stale ─────────────────────
def test_explains_normalisation_comment_states_no_count_that_can_go_stale():
    """`explain` said `event_id` appears in "ALL SIX sentences below" (sixteen `ExplainResult` returns follow it,
    stale before L42). It names no number now, so the next sentence cannot make it wrong."""
    src = (REPO / "sdk" / "src" / "foxy_audit" / "introspect.py").read_text(encoding="utf-8")
    assert "ALL SIX" not in src
    assert "`event_id` appears in every sentence below" in src


def test_the_testbed_family_map_quotes_no_stale_count():
    """The Testbed's family map said the misquoted count "is now five", a few lines under the comment L42 made
    SEVEN; it now points at the docstring's own count instead of restating it."""
    src = (REPO / "sdk" / "src" / "foxy_testbed" / "core.py").read_text(encoding="utf-8")
    assert "is now five" not in src
    assert "the count it also misquoted (\"Four of them\") now follows introspect's docstring" in src
