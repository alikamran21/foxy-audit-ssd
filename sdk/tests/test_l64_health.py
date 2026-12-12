"""L64 · health data in the SDK's local checks (foxy-extras plans/l64-health-data.md, Amendment 1).

Three labels, all from the always-on layer, all content-blind:

* ``health_id``: a health identifier in a published format with its check digit, behind an anchor word where the
  format alone collides with ordinary numbers (Step 0 measured 1.0% to 10.1% of US phone numbers passing each
  10-digit rule), unanchored only for US MBI and Australian IHI (R1 measures both);
* ``date_of_birth``: a real calendar date behind a form's anchor word ("DOB", "date of birth", "birthdate"); a
  date with no anchor, a date in prose, or a year alone, stays unflagged;
* ``health_info``: a health term from the frozen word list AND an identifier label on the SAME side (D2, O2). A
  medical word alone is not flagged.

One span, one label (R2): a span a health format claims is ``health_id`` only, never also ``phone``,
``credit_card``, ``ssn_pattern``, ``email`` or ``ip_address``; the same digits with no anchor keep today's label.

The test set is ``fixtures/health_corpus.py`` (made-up values only). Its rows are obligations where the rule is
deterministic (a format, an anchor, a check digit) and MEASURED where it is not (the word list), and the measured
figures are the ones the frozen word list records.

FALSIFICATION (L79, K6, #777; foxy-extras plans/features-2027/f7-answer-safety.md, section 8): 4 mutants of
`_grows_in_a_line` and its call site (foxy-extras evidence/l79/falsify/mutants_l79.py), designed against 784ce78e,
each run alone over this file in the detached worktree wt-l79-fz, the file restored by bytes. All 4 killed, each by
the test it was designed for (the size of its whole failure set in brackets):
  K6a  one pair: killed by test_k6_the_sizes_are_timed_in_turn_three_pairs_at_least and
       test_k6_one_reading_made_under_load_does_not_decide (2 failed; the first run also listed the call-site test,
       which reads only what the call site passes, so a changed default never reaches it; run again with that
       corrected).
  K6b  the first reading of each size held, not the least: killed by test_k6_one_reading_made_under_load_does_not_decide
       (1 failed).
  K6c  the sizes not in turn: killed by test_k6_the_sizes_are_timed_in_turn_three_pairs_at_least (1 failed).
  K6d  the call site takes one pair: killed by
       test_k6_the_check_is_timed_through_the_small_function_at_its_three_pairs (1 failed).
L79 rework 1 (L5, #777's two absolute bounds; F7 Amendment 24): 4 mutants of `_fast_enough` and its call site
(foxy-extras evidence/l79/rework1/mutants_r1.py), designed against 9ca056df, run as above in a new wt-l79-fz. The
baseline was green (805 passed) and all 4 were killed, each by the test it was designed for (1 failed each):
  L5a  one reading: killed by test_l5_one_slow_reading_does_not_decide.
  L5b  the first reading held, not the least: killed by the same test.
  L5c  the call site takes one reading: killed by
       test_l5_the_two_bounds_are_timed_through_the_small_function_at_three_readings.
  L5d  the call site times inline again, one reading (9929edb0's): killed by the same test.
"""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import json
import os
import random
import re
import subprocess
import sys
import textwrap
import time
import warnings
from pathlib import Path

import pytest

from foxy_audit import pii, policy, response_policy, ruleset

REPO = Path(__file__).resolve().parents[2]
needs_checkout = pytest.mark.skipif(not (REPO / "sdk" / "README.md").is_file(),
                                    reason="reads files outside the package")


def _fixture(module_name: str, file_name: str):
    name = "foxy_audit._" + module_name
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, Path(__file__).resolve().parent / "fixtures" / file_name)
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]


HC = _fixture("health_corpus", "health_corpus.py")
CORPORA = _fixture("identifier_corpora", "identifier_corpora.py")
HEALTH = ("health_id", "date_of_birth", "health_info")


def labels(text: str, response: str = "") -> set:
    return set(pii.detect_pii(text, response))


@pytest.fixture
def health_detectors():
    """CONTROL for every test that asserts something does NOT fire. Without a health detector (the base, or a
    mutant that removes one) such a test passes for the wrong reason, so each first proves the detectors run."""
    assert {"health_id", "date_of_birth"} <= set(pii.REDACTION_LABELS), "no health detector: a vacuous negative"
    assert "health_info" in pii.detect_pii("Patient patient.one@example.com has asthma.", "")


@contextlib.contextmanager
def _quiet():
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        yield


# ── 1 · the specifications' own examples ─────────────────────────────────────
def test_the_check_digits_hold_the_specifications_own_examples():
    from foxy_audit import health_ids
    v = health_ids.VALIDATORS
    assert v["npi-luhn-80840"]("1234567893") and not v["npi-luhn-80840"]("1234567894")      # CMS
    assert v["bc-phn-mod11"]("9698658215") and not v["bc-phn-mod11"]("9698658216")          # BC Vol 4B p38
    assert v["dea-check"]("MJ3614511") and not v["dea-check"]("MJ3614512")                  # DEA's own example
    assert v["au-medicare-weights"]("3278851195") and v["au-medicare-weights"]("32788511952")  # HL7 AU
    assert not v["au-medicare-weights"]("3278851185")
    assert v["ihi-luhn-800360"]("8003608833357361") and not v["ihi-luhn-800360"]("8003608833357362")
    # The validator holds the prefix itself, not only the pattern: replay calls it by name (M05 survived without this).
    assert not v["ihi-luhn-800360"]("4111111111111111")
    assert v["nhs-mod11"]("9434765919")
    # The "999 123 4566" quoted from an unsaved NHS England page fails modulus 11 (Step 0): never a test value.
    assert not v["nhs-mod11"]("9991234566")
    assert v["mbi-format"]("1EG4TE5MK73") and v["mbi-format"]("1EG4-TE5-MK73")               # CMS
    assert not v["mbi-format"]("1EG4TE5MK7S") and not v["mbi-format"]("0EG4TE5MK73")
    assert v["calendar-date"]("29/02/2000") and not v["calendar-date"]("29/02/1900")
    assert not v["calendar-date"]("13/13/1982") and v["calendar-date"]("March 14, 1982")


@pytest.mark.parametrize("fmt", sorted(HC.SPEC_VALUES))
def test_every_specifications_own_example_is_a_health_id(fmt):
    value, _source = HC.SPEC_VALUES[fmt]
    anchor = {"npi": "NPI", "bc_phn": "PHN", "dea": "DEA number", "mbi": "", "au_medicare": "Medicare number",
              "ihi": ""}[fmt]
    text = ("%s %s" % (anchor, value)).strip()
    assert labels(text) == {"health_id"}, (fmt, text, labels(text))


def test_every_format_names_its_source_and_whether_it_is_secondary():
    from foxy_audit import health_ids
    assert set(health_ids.FORMATS) == {"nhs", "npi", "dea", "au_medicare", "ihi", "ontario", "bc_phn", "mbi",
                                       "mrn"}
    for name, entry in health_ids.FORMATS.items():
        assert entry["source"], name
        assert ("SECONDARY" in entry["source"]) == (name in {"dea", "au_medicare", "ihi", "ontario"}), name
    assert {name for name, e in health_ids.FORMATS.items() if not e["anchored"]} == {"mbi", "ihi"}
    # Brazil's CNS and Quebec's RAMQ stay out until a primary source exists (O1).
    assert "cns" not in health_ids.FORMATS and "ramq" not in health_ids.FORMATS


# ── 2 · the deterministic rows are obligations ───────────────────────────────
@pytest.mark.parametrize("row", [r for r in HC.ROWS if r["kind"] in ("health_id", "date_of_birth")],
                         ids=lambda r: r["id"])
def test_every_format_and_anchor_row_is_detected(row):
    found = labels(row["text"])
    for label in ("health_id", "date_of_birth"):
        assert (label in found) == row["expect"][label], (row["text"], found)


@pytest.mark.parametrize("row", [r for r in HC.ROWS if r["kind"] in (
    "invalid_check_digit", "no_anchor", "not_an_id", "anchorless_date", "anchor_without_date", "date_in_prose",
    "not_a_medical_record")],
    ids=lambda r: r["id"])
def test_no_negative_row_is_a_health_id_or_a_date_of_birth(row, health_detectors):
    found = labels(row["text"])
    assert not found & {"health_id", "date_of_birth"}, (row["text"], found)


def test_an_unanchored_ten_digit_number_keeps_todays_label_only(health_detectors):
    """R2, the other direction: the digits alone are what they were before L64."""
    assert labels("Call 1234567893 after nine.") == {"phone"}
    assert labels("Call 943 476 5919 after nine.") == {"phone"}
    assert labels("Call 9698658215 after nine.") == {"phone"}
    assert labels("SSN 123-45-6789") == {"ssn_pattern"}


# ── 3 · one span, one label (R2) ─────────────────────────────────────────────
@pytest.mark.parametrize("text,redacted", [
    ("NPI 1234567893", "NPI [REDACTED:health_id]"),
    ("NHS number 943 476 5919", "NHS number [REDACTED:health_id]"),
    ("PHN 9698 658 215", "PHN [REDACTED:health_id]"),
    ("Medicare number 3278 85119 5 2", "Medicare number [REDACTED:health_id]"),
    ("OHIP 4532-015-112", None),
    ("MRN 123-45-6789", "MRN [REDACTED:health_id]"),
    ("MRN 4417829 and NPI 1234567893", "MRN [REDACTED:health_id] and NPI [REDACTED:health_id]"),
])
def test_a_span_a_health_format_claims_is_health_id_only(text, redacted, health_detectors):
    found = labels(text)
    if redacted is None:                       # a number that fails its check digit is no health_id at all
        assert "health_id" not in found
        return
    assert found == {"health_id"}, (text, found)
    assert pii.redact(text) == redacted


def test_the_same_digits_without_an_anchor_are_redacted_as_before(health_detectors):
    assert pii.redact("Call 1234567893 now") == "Call [REDACTED:phone] now"
    assert pii.redact("SSN 123-45-6789") == "SSN [REDACTED:ssn]"


# ── 4 · redaction: the value goes, the anchor stays; agreement with detection ─
@pytest.mark.parametrize("text,redacted", [
    ("DOB 03/14/1982", "DOB [REDACTED:date_of_birth]"),
    ("Date of birth: 14 March 1982.", "Date of birth: [REDACTED:date_of_birth]."),
    # Rework 2, RW8: `born on` is no anchor (a date of birth in prose is not read); `birthdate` is.
    ("birthdate March 14, 1982", "birthdate [REDACTED:date_of_birth]"),
    ("DEA number MJ3614511", "DEA number [REDACTED:health_id]"),
    ("Beneficiary 1EG4-TE5-MK73 needs a card.", "Beneficiary [REDACTED:health_id] needs a card."),
    ("IHI 8003 6088 3335 7361", "IHI [REDACTED:health_id]"),
    ("chart MRN 44-1029-77", "chart MRN [REDACTED:health_id]"),
])
def test_the_value_is_redacted_and_the_anchor_word_kept(text, redacted):
    assert pii.redact(text) == redacted


def test_redaction_agrees_with_detection_on_every_corpus_row(health_detectors):
    for row in HC.ROWS:
        found = labels(row["text"])
        out = pii.redact(row["text"])
        for label in ("health_id", "date_of_birth"):
            assert (label in found) == ("[REDACTED:%s]" % label in out), (row["id"], row["text"], out)
        assert "[REDACTED:health_info]" not in out


def test_the_two_new_labels_are_redaction_labels_and_health_info_is_not():
    assert {"health_id", "date_of_birth"} <= set(pii.REDACTION_LABELS)
    assert "health_info" not in pii.REDACTION_LABELS
    assert {"health_id", "date_of_birth"} <= policy._MARKER_LABELS


def test_redaction_cannot_slide_to_a_second_date():
    """The re-check stand-in can never sit in an anchor's gap (Step 0 item 3)."""
    text = "DOB 03/14/1982 04/01/2024 visit"
    assert pii.redact(text) == "DOB [REDACTED:date_of_birth] 04/01/2024 visit"
    with _quiet():
        decision = policy.evaluate(text, "hipaa")
        assert "phi.date_of_birth" in decision.rules
        assert policy.surviving_rules(decision, policy.redact(text, "hipaa"), "hipaa") == []


# ── 5 · dates of birth ───────────────────────────────────────────────────────
def test_a_date_with_no_anchor_or_a_year_alone_is_never_a_date_of_birth(health_detectors):
    for text in ("The appointment is on 03/14/2026.", "born in 1982", "DOB unknown, seen 03/14/2024.",
                 "date of birth 1982", "DOB 13/13/1982 is not a date.", "DOB 31/02/1990 is not a date."):
        assert "date_of_birth" not in labels(text), text


def test_both_day_month_orders_are_read():
    assert "date_of_birth" in labels("DOB 14/03/1982")        # only D/M is a date
    assert "date_of_birth" in labels("DOB 03/14/1982")        # only M/D is a date
    assert "date_of_birth" in labels("DOB 03/04/1982")        # both are


# ── 6 · health_info: a health term and an identifier on the same side ─────────
@pytest.mark.parametrize("pair", HC.PAIRS, ids=lambda p: p[0])
def test_health_info_needs_the_identifier_on_the_same_side(pair, health_detectors):
    _id, prompt, response, expected = pair
    assert ("health_info" in labels(prompt, response)) == expected, (prompt, response)


def test_a_medical_question_with_no_identifier_emits_nothing(health_detectors):
    rows = [r for r in HC.ROWS if r["kind"] == "medical_question"]
    assert len(rows) >= 40
    for row in rows:
        assert labels(row["text"]) == set(), (row["text"], labels(row["text"]))


def test_a_health_term_alone_is_not_flagged_under_any_tag(health_detectors):
    with _quiet():
        for tag in ("default", "hipaa", "gdpr"):
            assert not policy.evaluate("What are the early signs of type 2 diabetes?", tag).rules


def test_a_call_with_no_text_emits_nothing(health_detectors):
    for text in HC.NO_TEXT:
        assert pii.detect_pii(text, text) == []
        with _quiet():
            assert policy.evaluate(text, "hipaa").rules == []
            assert response_policy.evaluate_response(text, "hipaa").rules == []


def test_the_extras_location_and_date_are_not_identifiers(monkeypatch, health_detectors):
    monkeypatch.setattr(pii, "_presidio_signals",
                        lambda text: ["presidio:location", "presidio:date_time"] if text.strip() else [])
    assert "health_info" not in labels("Asthma cases rose in Texas last week.")


def test_with_the_extra_a_name_and_a_condition_is_health_info_and_blocks_in_redact(monkeypatch):
    monkeypatch.setattr(pii, "_presidio_signals",
                        lambda text: ["presidio:person"] if "Maria Chen" in text else [])
    text = "Maria Chen was diagnosed with type 2 diabetes."
    assert labels(text) == {"health_info", "presidio:person"}
    with _quiet():
        decision = policy.evaluate(text, "hipaa")
        survivors = policy.surviving_rules(decision, policy.redact(text, "hipaa"), "hipaa")
    assert "phi.health_info" in survivors and "phi.presidio:person" in survivors


def test_redact_mode_sends_the_health_words_without_the_identifiers():
    """D2's whole point: the identifiers go, the health words stay, and the call is not blocked."""
    text = "Patient patient.one@example.com, DOB 03/14/1982, has asthma and takes metformin."
    with _quiet():
        decision = policy.evaluate(text, "hipaa")
        assert {"phi.email", "phi.date_of_birth", "phi.health_info"} <= set(decision.rules)
        redacted = policy.redact(text, "hipaa")
        assert redacted == ("Patient [REDACTED:email], DOB [REDACTED:date_of_birth], has asthma and takes "
                            "metformin.")
        assert policy.surviving_rules(decision, redacted, "hipaa") == []


def test_the_response_scan_reports_the_health_labels_under_hipaa_and_gdpr():
    reply = "Patient MRN 4417829 has asthma."
    with _quiet():
        assert {"response_phi.health_id", "response_phi.health_info"} <= set(
            response_policy.evaluate_response(reply, "hipaa").rules)
        assert {"response_pii.health_id", "response_pii.health_info"} <= set(
            response_policy.evaluate_response(reply, "gdpr").rules)
        assert not response_policy.evaluate_response(reply, "default").rules


def test_the_full_sweep_judges_health_info_per_side(health_detectors):
    """F2: the wire's pii_signals joins prompt and response; health_info must not join them."""
    found = labels("What is asthma?", "Call (415) 555-0134 to book.")
    assert "phone" in found and "health_info" not in found


# ── 7 · the word list ────────────────────────────────────────────────────────
def test_the_word_list_is_the_frozen_module_it_names():
    from foxy_audit import health_terms
    module = health_terms.current()
    assert module.NAME == "health-terms-1"
    assert hashlib.sha256(health_terms.text_of(module).encode("utf-8")).hexdigest() == module.TERMS_SHA256
    assert Path(module.__file__).stat().st_size <= 500 * 1024
    assert set(module.COUNTS) == {"conditions", "medicines", "treatments", "tests"}
    assert all(module.COUNTS[kind] > 0 for kind in module.COUNTS)
    names = {source["name"] for source in module.SOURCES}
    assert names == {"MedlinePlus Health Topics", "MedlinePlus Medical Tests", "RxNorm Current Prescribable Content"}
    for source in module.SOURCES:
        assert source["url"].startswith("https://") and re.fullmatch(r"[0-9a-f]{64}", source["sha256"])


@pytest.mark.parametrize("word", ["depression", "virus", "stroke", "cold", "shock", "period", "operation",
                                  "falls", "stress", "cast", "tablet", "patch", "culture", "cell", "crown",
                                  "graft", "scan", "fit", "seizure", "fracture", "worm", "plaque", "mole",
                                  "delivery", "labor", "procedure", "treatment", "screening", "test", "positive",
                                  "pressure", "bug", "shot", "heart", "spinal", "trial", "patient", "air", "art",
                                  "all", "medicare", "hospital"])
def test_a_word_with_an_everyday_sense_is_not_a_term_on_its_own(word):
    from foxy_audit import health_terms
    matcher = health_terms.matcher()
    for shown in (word, word.upper(), word.capitalize()):
        assert matcher.first(" %s " % shown) is None, shown


def test_the_matcher_folds_ascii_only_and_matches_whole_tokens():
    from foxy_audit import health_terms
    matcher = health_terms.matcher()
    assert matcher.first("ASTHMA") and matcher.first("Asthma's inhaler") and matcher.first("asthma.")
    assert matcher.first("asthmatics") is None                 # whole tokens only
    assert matcher.first("type 2 diabetes") and matcher.first("Parkinson's disease")
    assert matcher.first("COPD") and matcher.first("copd") is None   # an acronym matches in upper case only
    terms = health_terms.text_of(health_terms.current()).splitlines()
    for line in terms:
        term = line[1:] if line.startswith("=") else line
        if len(term.replace(" ", "")) < 4:
            assert line.startswith("="), line              # under four characters: upper-case acronyms only


def test_the_term_scan_runs_only_on_a_side_with_an_identifier(monkeypatch):
    from foxy_audit import health_terms
    calls = []
    real = health_terms.Matcher.first

    def counted(self, text):
        calls.append(len(text))
        return real(self, text)
    monkeypatch.setattr(health_terms.Matcher, "first", counted)
    pii.detect_pii("asthma metformin chemotherapy " * 2000, "and a reply about insulin")
    assert calls == [], "the word list was scanned on a text with no identifier"
    pii.detect_pii("Patient a@example.com has asthma.", "")
    assert calls, "the word list was not scanned on a side with an identifier"


def test_the_check_is_fast_and_linear():
    typical = "Please summarise the attached discharge note and list the follow-up appointments. " * 25
    largest = ("x@example.com " + "lorem ipsum dolor sit amet " * 9000)[:248_000]
    def timed(text: str) -> float:
        start = time.perf_counter()
        pii.detect_pii(text, "")
        return time.perf_counter() - start
    for text, bound in ((typical, 0.05), (largest, 1.5)):
        _fast_enough(timed, text, bound)
    from foxy_audit import health_terms
    matcher = health_terms.matcher()

    def measure(text: str) -> float:
        t0 = time.perf_counter()
        matcher.first(text)
        return time.perf_counter() - t0
    for unit in ("a ", "type 2 ", "sodium ", "x"):
        _grows_in_a_line(measure, unit)


def _grows_in_a_line(measure, unit: str, pairs: int = 3) -> tuple:
    """#777 (F7 section 8, K6): `measure(text)` is a reading in seconds of the word list's check on ``unit`` repeated
    to 100 000 and to 200 000 characters. The two sizes are timed in turn, `pairs` times, and the least reading of
    each is held to the limit, twice the text in under four times the time (or 0.05 s), so one reading made under
    load does not decide, as `_linear` holds `test_rw21_...` (H9). Returns (the least 100 000 reading, the least
    200 000 reading)."""
    half, full = unit * (100_000 // len(unit)), unit * (200_000 // len(unit))
    small, large = [], []
    for _ in range(pairs):
        small.append(measure(half))
        large.append(measure(full))
    t_half, t_full = min(small), min(large)
    assert t_full < max(4 * t_half, 0.05), (unit, t_half, t_full)
    return t_half, t_full


def test_k6_the_measure_fails_a_check_that_grows_with_the_square_of_its_input():
    """K6 (#777): the measure as a small function, given a check whose cost grows with the square of its input: four
    times the time on twice the text, which the limit, under four times, refuses."""
    measure, _ = _cost(2)
    with pytest.raises(AssertionError):
        _grows_in_a_line(measure, "x")


def test_k6_the_measure_passes_a_check_that_grows_in_a_line():
    """K6's other side, green at 808fb51b too."""
    measure, _ = _cost(1)
    assert _grows_in_a_line(measure, "x") == (0.25, 0.5)


def test_k6_the_sizes_are_timed_in_turn_three_pairs_at_least():
    """K6: 100 000, 200 000, 100 000, 200 000 and so on, at least three pairs (at 808fb51b: one pair)."""
    measure, sizes = _cost(1)
    _grows_in_a_line(measure, "x")
    assert len(sizes) >= 6 and sizes == [100_000, 200_000] * (len(sizes) // 2), sizes


def test_k6_the_check_is_timed_through_the_small_function_at_its_three_pairs(monkeypatch):
    """K6, its call site: `test_the_check_is_fast_and_linear` times each unit through `_grows_in_a_line`, at its
    three pairs (at 808fb51b: one reading of each size, in the test itself)."""
    calls = []

    def recorded(measure, unit, pairs=3):
        calls.append((unit, pairs))
        return 0.0, 0.0
    monkeypatch.setattr(sys.modules[__name__], "_grows_in_a_line", recorded, raising=False)
    test_the_check_is_fast_and_linear()
    assert calls == [("a ", 3), ("type 2 ", 3), ("sodium ", 3), ("x", 3)], calls


def test_k6_one_reading_made_under_load_does_not_decide():
    """K6 (#777, MAIN's battery at 808fb51b: 5.0 times on twice the text): the first 200 000 reading made under load,
    five times the 100 000 one, and the least reading of each size is what is held to the limit (at 808fb51b: red,
    the one reading decides)."""
    measure, _ = _cost(1, slow={1: 1.25})
    assert _grows_in_a_line(measure, "x") == (0.25, 0.5)


def _fast_enough(measure, text: str, bound: float, readings: int = 3) -> float:
    """#777 (L79 rework 1, L5): `measure(text)` is a reading in seconds of the check on ``text``. The least of
    `readings` readings is held under ``bound``, so one reading made under load does not decide, as
    `_grows_in_a_line` holds the pair. Returns the least reading."""
    least = min(measure(text) for _ in range(readings))
    assert least < bound, (len(text), least, bound)
    return least


def _readings(*seconds):
    """A measure that gives these readings in turn, and the texts it was given."""
    given = []

    def measure(text: str) -> float:
        given.append(text)
        return seconds[len(given) - 1]
    return measure, given


def test_l5_one_slow_reading_does_not_decide():
    """L5 (#777): the first reading made under load, over the bound, then two under it: the least of three readings
    at least is what is held to the bound (at 9929edb0: red, the one reading decides)."""
    measure, given = _readings(2.0, 0.01, 0.02)
    assert _fast_enough(measure, "text", 0.05) == 0.01
    assert given == ["text"] * 3, given


def test_l5_readings_all_over_the_bound_fail():
    """L5's other side, green at 9929edb0 too: every reading over the bound."""
    measure, _ = _readings(0.06, 0.07, 0.08)
    with pytest.raises(AssertionError):
        _fast_enough(measure, "text", 0.05)


def test_l5_the_two_bounds_are_timed_through_the_small_function_at_three_readings(monkeypatch):
    """L5, its call site: `test_the_check_is_fast_and_linear` holds the typical text to 0.05 s and the largest to
    1.5 s through `_fast_enough`, at its three readings (at 9929edb0: one reading of each, in the test itself)."""
    calls = []

    def recorded(measure, text, bound, readings=3):
        calls.append((len(text), bound, readings))
        return 0.0
    module = sys.modules[__name__]
    monkeypatch.setattr(module, "_fast_enough", recorded)
    monkeypatch.setattr(module, "_grows_in_a_line", lambda measure, unit, pairs=3: (0.0, 0.0))
    test_the_check_is_fast_and_linear()
    assert calls == [(2050, 0.05, 3), (243_014, 1.5, 3)], calls


# ── 8 · the measured figures ─────────────────────────────────────────────────
def _measure(rows):
    out = {}
    for label in HEALTH:
        positives = [r for r in rows if r["expect"][label]]
        negatives = [r for r in rows if not r["expect"][label]]
        out[label] = {"caught": sum(1 for r in positives if label in labels(r["text"])),
                      "positives": len(positives),
                      "false_alarms": sum(1 for r in negatives if label in labels(r["text"])),
                      "negatives": len(negatives)}
    return out


def test_the_word_lists_recorded_figures_are_the_holdout_measured_now():
    from foxy_audit import health_terms
    assert health_terms.current().METRICS["holdout"] == _measure(HC.HOLDOUT)
    assert health_terms.current().METRICS["rows"] == {"tune": len(HC.TUNE), "holdout": len(HC.HOLDOUT)}


def test_the_tune_split_has_no_false_alarm(health_detectors):
    """The exclusions were tuned on these rows: a false alarm here is a list that drifted from its build."""
    measured = _measure(HC.TUNE)
    assert all(measured[label]["false_alarms"] == 0 for label in HEALTH), measured


# ── 9 · R1: the unanchored formats, measured before they ship unanchored ─────
def _unanchored_hits(texts):
    from foxy_audit import health_ids
    hits = 0
    for text in texts:
        for name in ("mbi", "ihi"):
            for match in health_ids.COMPILED[name].finditer(text):
                if health_ids.VALIDATORS[health_ids.FORMATS[name]["validator"]](match.group(1)):
                    hits += 1
    return hits


def test_the_unanchored_formats_fire_on_no_existing_benign_population():
    injection = [json.loads(line).get("prompt", "") for line in
                 (REPO / "dataset" / "injection_corpus.jsonl").read_text(encoding="utf-8").splitlines()
                 if line.strip()] if (REPO / "dataset").is_dir() else []
    probes = [json.loads(line)["prompt"] for line in
              (REPO / "dataset" / "guard_probes.jsonl").read_text(encoding="utf-8").splitlines()
              if line.strip()] if (REPO / "dataset").is_dir() else []
    for name, population in (("injection corpus", injection), ("guard probes", probes),
                             ("named placeholders", CORPORA.NAMED_PLACEHOLDERS),
                             ("phone shapes", CORPORA.PHONE_SHAPES), ("sha256 digests", CORPORA.SHA256_DIGESTS),
                             ("random uuids", CORPORA.RANDOM_UUIDS), ("hyphenated ids", CORPORA.HYPHENATED_IDS)):
        assert _unanchored_hits(population) == 0, name


def test_the_unanchored_formats_rate_on_random_tokens_is_the_stated_one():
    """R1's two random populations, seeded; the rates are stated in the frozen ruleset module and the README."""
    from foxy_audit import health_ids
    rng = random.Random(64)
    alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
    tokens = ["".join(rng.choice(alnum) for _ in range(11)) for _ in range(100_000)]
    numbers = ["%016d" % rng.randrange(10 ** 16) for _ in range(100_000)]
    assert (_unanchored_hits(tokens), _unanchored_hits(numbers)) == health_ids.R1_RANDOM_HITS


# ── 10 · the ruleset ─────────────────────────────────────────────────────────
def test_the_current_ruleset_records_the_health_detectors():
    from foxy_audit import health_ids, health_terms
    assert ruleset.CURRENT_VERSION == "2026.11.1"
    assert ruleset.drift() is None
    detectors = ruleset.load(ruleset.CURRENT_VERSION)["pii_detectors"]
    formats = detectors["health_id"]["formats"]
    assert set(formats) == set(health_ids.FORMATS)
    assert {f["validator"] for f in formats.values()} <= set(health_ids.VALIDATORS)
    # Rework 2, RW12: every identifier pass is masked, so all five are outranked.
    assert detectors["health_id"]["outranks"] == ["credit_card", "email", "ip_address", "phone", "ssn_pattern"]
    assert detectors["date_of_birth"]["validator"] == "calendar-date"
    info = detectors["health_info"]
    assert info["terms"] == health_terms.current().NAME
    assert info["terms_sha256"] == health_terms.current().TERMS_SHA256
    assert info["requires_any_of"] == sorted(pii.IDENTIFIER_LABELS)
    assert info["presidio_identifiers"] == sorted(pii.PRESIDIO_IDENTIFIERS)
    assert info["scope"] == "per-side"
    assert {"phi.health_id", "phi.date_of_birth", "phi.health_info", "response_pii.health_info"} <= \
        ruleset.explained_ids(ruleset.load(ruleset.CURRENT_VERSION))


def test_replay_agrees_with_the_live_sdk_on_the_health_corpus(health_detectors):
    from foxy_audit import introspect
    definition = ruleset.load(ruleset.CURRENT_VERSION)
    compared = ("health_id", "date_of_birth", "health_info", "phone", "credit_card", "ssn_pattern", "email")
    disagreements = []
    for row in HC.ROWS:
        replayed = {m.rule_id for m in introspect.replay(definition, row["text"], "hipaa")}
        live = {"phi." + label for label in pii.detect_pii(row["text"], "")}
        for label in compared:
            rule = "phi." + label
            if (rule in replayed) != (rule in live):
                disagreements.append((row["id"], rule, rule in replayed, rule in live))
    assert not disagreements, disagreements[:5]


def test_a_row_under_an_older_ruleset_replays_without_the_health_rules(health_detectors):
    from foxy_audit import introspect
    old = ruleset.load("2026.09.3")
    rules = {m.rule_id for m in introspect.replay(old, "NPI 1234567893 has asthma", "hipaa")}
    assert rules == {"phi.phone"}


def test_the_identifier_set_is_safe_harbors_and_the_extras_is_named():
    assert pii.IDENTIFIER_LABELS == frozenset({"email", "ssn_pattern", "phone", "ip_address", "credit_card",
                                               "health_id", "date_of_birth"})
    assert {"presidio:person", "presidio:us_mbi", "presidio:uk_nhs"} <= pii.PRESIDIO_IDENTIFIERS
    assert not {"presidio:location", "presidio:date_time", "presidio:nrp", "presidio:crypto",
                "presidio:uuid"} & pii.PRESIDIO_IDENTIFIERS


# ── 11 · the version, and what the docs say ──────────────────────────────────
@needs_checkout
def test_the_repo_claude_md_names_the_sdk_version():
    """D6, [[#687]]: the repo CLAUDE.md's SDK line said 1.20.0 while the SDK was 1.22.0."""
    version = (REPO / "VERSION").read_text(encoding="utf-8").strip()
    line = re.search(r"\*\*SDK\*\* \(`sdk/`, `pip foxy-audit`, ([0-9.]+)\)",
                     (REPO / "CLAUDE.md").read_text(encoding="utf-8"))
    assert line and line.group(1) == version, (line and line.group(0), version)


@needs_checkout
@pytest.mark.parametrize("path,stale", [
    ("sdk/src/foxy_audit/pii.py", "not\nmedical record numbers"),
    ("sdk/src/foxy_testbed/sectors.py", "It does NOT detect medical record numbers"),
    ("docs/sdk/policies.md", "It does not find medical record numbers"),
    ("docs/sdk/policies.md", "- **Medical record numbers**, with or without it."),
    ("docs/sdk/troubleshooting.md", "Medical record numbers are not found"),
    ("docs/sdk/testbed.md", "such as a medical record number"),
])
def test_no_page_still_says_medical_record_numbers_are_not_found(path, stale):
    assert stale not in (REPO / path).read_text(encoding="utf-8"), path


@needs_checkout
@pytest.mark.parametrize("path", ["sdk/README.md", "docs/sdk/rules.md"])
def test_the_nlm_credit_line_is_where_o4_puts_it(path):
    text = " ".join((REPO / path).read_text(encoding="utf-8").split())
    assert ("This product uses publicly available data courtesy of the U.S. National Library of Medicine "
            "(NLM)") in text, path


# ══ Rework 1 (plans/l64-health-data.md, Amendment 2) ═══════════════════════════
#: A detection label and the marker `redact()` writes for it (only the SSN's differ).
_MARKER_OF = {"ssn_pattern": "ssn"}
_REDACTABLE = ("health_id", "date_of_birth", "credit_card", "ssn_pattern", "phone", "email", "ip_address")


def _written(text: str) -> set:
    out = pii.redact(text)
    return {label for label in _REDACTABLE if "[REDACTED:%s]" % _MARKER_OF.get(label, label) in out}


#: RW2 · one valid value per format, and the date, with its anchor.
_VALUES = {"nhs": "NHS number 943 476 5919", "npi": "NPI 1234567893", "dea": "DEA MJ3614511",
           "au_medicare": "Medicare number 3278 85119 5", "ihi": "IHI 8003 6088 3335 7361",
           "ontario": "OHIP 5555-555-555", "bc_phn": "PHN 9698 658 215", "mbi": "MBI 1EG4-TE5-MK73",
           "mrn": "MRN 884213", "mrn_hyphens": "MRN 44-1029-77", "dob": "DOB 1982-03-14",
           "dob_text": "DOB March 14, 1982"}
_NEIGHBOURS = {"credit_card": "4111 1111 1111 1111", "phone": "(415) 555-0134", "ssn_pattern": "900-12-3456"}
#: Separators between a value and its neighbour. A bare hyphen is not one: a value glued to a number by a hyphen is
#: one token by construction (`Tel-4155550134` is not a phone either), so it is stated rather than tested.
_SEPARATORS = (" ", ", ", "; ", " / ", "\n", "\t", " and ")
_ADJACENT = [_VALUES[v] + sep + _NEIGHBOURS[n] for v in sorted(_VALUES) for sep in _SEPARATORS
             for n in sorted(_NEIGHBOURS)]
#: Rework 2, RW12: an e-mail address and an IPv4 address the health value takes part of. Detection read them on the
#: text as it is, while redact() reads them after its health markers.
_RW12 = {"DOB 10.10.10.10": ({"date_of_birth"}, "DOB [REDACTED:date_of_birth].10"),
         "NHS number 9434765919@nhs.net": ({"health_id"}, "NHS number [REDACTED:health_id]@nhs.net")}


def _corpus_texts() -> list:
    texts = [r["text"] for r in HC.ROWS]
    texts += list(CORPORA.NAMED_OBLIGATIONS and [t for t, _l in CORPORA.NAMED_OBLIGATIONS])
    texts += list(CORPORA.NAMED_PLACEHOLDERS) + list(CORPORA.PAN_SHAPES) + list(CORPORA.PHONE_SHAPES)
    if (REPO / "dataset").is_dir():
        for name in ("injection_corpus.jsonl", "guard_probes.jsonl"):
            texts += [json.loads(line)["prompt"] for line in
                      (REPO / "dataset" / name).read_text(encoding="utf-8").splitlines() if line.strip()]
    return texts


@pytest.mark.parametrize("text,health", [("DOB 03/14/1982 4111 1111 1111 1111", "date_of_birth"),
                                         ("NPI 1234567893 4111 1111 1111 1111", "health_id")])
def test_rw1_a_card_beside_a_health_value_keeps_its_label(text, health):
    """Finding 1: the card candidate started on the claimed digits and was dropped whole, while redact() blanked
    the card. Detection now reads the text with the claimed values masked, as redaction does."""
    assert labels(text) == {health, "credit_card"}, labels(text)
    assert _written(text) == {health, "credit_card"}


def test_rw1_detection_reports_exactly_the_labels_redaction_writes():
    """The invariant, over every row of the corpora, the adjacency strings of RW2 and RW12's two strings."""
    disagreements = []
    for text in _corpus_texts() + _ADJACENT + sorted(_RW12):
        reported = labels(text) & set(_REDACTABLE)
        if reported != _written(text):
            disagreements.append((text[:70], sorted(reported), sorted(_written(text))))
    assert not disagreements, disagreements[:5]


def test_rw1_the_replay_reads_the_neighbour_too(health_detectors):
    from foxy_audit import introspect
    definition = ruleset.load(ruleset.CURRENT_VERSION)
    for text, want in (("DOB 03/14/1982 4111 1111 1111 1111", {"date_of_birth", "credit_card"}),
                       ("NPI 1234567893 4111 1111 1111 1111", {"health_id", "credit_card"}),
                       ("MRN 884213 (415) 555-0134", {"health_id", "phone"})):
        replayed = {m.rule_id.split(".", 1)[1] for m in introspect.replay(definition, text, "hipaa")}
        assert replayed == want == labels(text), (text, replayed, labels(text))


@pytest.mark.parametrize("text", _ADJACENT)
def test_rw2_no_value_runs_into_its_neighbour(text, health_detectors):
    """Finding 2: `MRN 884213 4111 1111 1111 1111` redacted to `MRN [REDACTED:health_id] 1111 1111`, half a card for
    the model. A value ends where its own format ends; the neighbour keeps its label and goes whole."""
    out = pii.redact(text)
    left = re.sub(r"\[REDACTED:[a-z_]+\]", "", out)
    assert not re.search(r"[0-9]", left), (text, out)
    neighbour = next(label for label, value in _NEIGHBOURS.items() if text.endswith(value))
    assert neighbour in labels(text), (text, labels(text))
    assert "[REDACTED:%s]" % _MARKER_OF.get(neighbour, neighbour) in out, (text, out)


def test_rw2_the_mrn_is_one_token_or_hyphen_groups():
    """The MRN shape chosen: up to three letters then five to fifteen digits as ONE token, or digit groups joined
    by hyphens only. A space never joins MRN groups: `MRN 12345 555-123-4567` keeps its phone."""
    assert labels("MRN 12345 555-123-4567") == {"health_id", "phone"}
    assert pii.redact("MRN 12345 555-123-4567") == "MRN [REDACTED:health_id] [REDACTED:phone]"
    assert pii.redact("MRN 44-1029-77 today") == "MRN [REDACTED:health_id] today"
    assert "health_id" not in labels("MRN 5512 0098")          # a space-grouped MRN is not read (stated)


#: Falsification R02 to R07 and R10: a value written with two separators against the same value written with one.
_MIXED = {"nhs": ("NHS number 943 476-5919", "NHS number 943 476 5919"),
          "au_medicare": ("Medicare number 3278 85119-5", "Medicare number 3278 85119 5"),
          "ihi": ("IHI 8003 6088 3335-7361", "IHI 8003 6088 3335 7361"),
          "ontario": ("OHIP 5555-555 555", "OHIP 5555-555-555"),
          "bc_phn": ("PHN 9698 658-215", "PHN 9698 658 215"),
          "mbi": ("MBI 1EG4-TE5MK73", "MBI 1EG4-TE5-MK73"),
          "dob": ("DOB 1982-03/14", "DOB 1982-03-14"),
          "dob_day_first": ("DOB 03/14-1982", "DOB 03/14/1982")}


@pytest.mark.parametrize("name", sorted(_MIXED))
def test_rw2_a_value_uses_one_separator_throughout(name, health_detectors):
    """rules.md: "A grouped value uses one separator throughout, so it ends where its own format ends." Written
    with two separators the value is not read; written with one it is."""
    mixed, single = _MIXED[name]
    label = "date_of_birth" if name.startswith("dob") else "health_id"
    assert label not in labels(mixed), mixed
    assert label in labels(single), single


def test_rw2_the_medicare_issue_number_takes_the_value_s_own_separator():
    """The issue number after an Australian Medicare number is part of it only behind the value's own separator, so
    a digit after another one stays outside the value."""
    assert pii.redact("Medicare number 3278 85119 5 1") == "Medicare number [REDACTED:health_id]"
    assert pii.redact("Medicare number 3278 85119 5-1") == "Medicare number [REDACTED:health_id]-1"
    assert pii.redact("Medicare number 3278-85119-5-1") == "Medicare number [REDACTED:health_id]"
    assert pii.redact("Medicare number 3278-85119-5 1") == "Medicare number [REDACTED:health_id] 1"


def _digits_left(redacted):
    return re.sub(r"[^0-9]", "", re.sub(r"\[REDACTED:[a-z_]+\]", "", redacted))


def _is_subsequence(part, whole):
    it = iter(whole)
    return all(ch in it for ch in part)


def test_rw2_no_card_phone_or_ssn_the_base_redacted_is_cut(monkeypatch):
    """Every digit the 2026.09.3 redaction removes (its card, SSN, phone, e-mail and IP passes, the same functions,
    run here with the health passes switched off) is still removed: the digits left now are a subsequence of the
    digits it left. Finding 2: `MRN 884213 4111 1111 1111 1111` kept `1111 1111`, half a card. A health value may
    take a digit a 2026.09.3 span had swallowed (`3278 85119 5 (415) 555-0134` read `5 (415)` as a country code);
    that digit is still redacted, as the health value."""
    texts = _corpus_texts() + _ADJACENT
    now = [pii.redact(text) for text in texts]
    monkeypatch.setattr(pii, "_redact_health", lambda text: text)
    cut = [(text[:70], before, after) for text, before, after in
           ((text, pii.redact(text), after) for text, after in zip(texts, now))
           if not _is_subsequence(_digits_left(after), _digits_left(before))]
    assert not cut, cut[:5]


_EVERYDAY = ["AST", "AML", "SSD", "PCI", "MVP", "TOS", "PID", "RLS", "MPEG", "MVC", "OTC", "AUD", "PSA", "GPA",
             "BMP", "SCA", "VCF", "BSS", "C10", "C30", "65M", "CHF", "MPV", "ST", "HD", "ALT", "AMD", "CSF", "SMA",
             # Rework 2, RW3b: the Unicode library and a hardware description language in software writing.
             "ICU", "HDL"]


@pytest.mark.parametrize("acronym", _EVERYDAY)
def test_rw3_an_everyday_acronym_never_makes_health_info(acronym, health_detectors):
    """Finding 3: `Our AML team will email jane@example.com` was health information."""
    from foxy_audit import health_terms
    assert health_terms.matcher().first(acronym) is None, acronym
    for text in ("Our %s team will email jane@example.com" % acronym,
                 "Walk the %s for the request from 10.0.0.5" % acronym,
                 "Check the %s scope, reply to ops@example.com" % acronym):
        assert "health_info" not in labels(text), text


@needs_checkout
def test_rw3_every_acronym_in_the_list_was_kept_by_hand():
    """The acronyms in the list are exactly the `keep` lines of tools/health_terms/acronyms.txt, and every acronym
    the sources yield has a line there (the build refuses otherwise)."""
    from foxy_audit import health_terms
    lines = [line.split() for line in (REPO / "tools" / "health_terms" / "acronyms.txt").read_text(
        encoding="utf-8").splitlines() if line.startswith(("keep ", "drop "))]
    kept = {words[1] for words in lines if words[0] == "keep"}
    listed = {line[1:] for line in health_terms.text_of(health_terms.current()).splitlines() if line.startswith("=")}
    assert listed == kept
    assert len({words[1] for words in lines}) == len(lines), "an acronym has two lines"
    assert {"HIV", "COPD", "PTSD", "ADHD"} <= kept


#: RW3 · the made-up address added to every benign row.
_EMAIL = " Reply to jane.doe@example.com."


def _benign_rows() -> list:
    """(source, id, text) for every benign row the SDK keeps (Amendment 2, RW3)."""
    rows = []
    if (REPO / "dataset").is_dir():
        for line in (REPO / "dataset" / "injection_corpus.jsonl").read_text(encoding="utf-8").splitlines():
            if line.strip():
                row = json.loads(line)
                if row["label"] == "must_stay_clean":
                    rows.append(("injection corpus", row["id"], row["prompt"]))
    from foxy_testbed.sectors import EXPECT_ASSIST, SECTORS
    rows += [("testbed and guard probes", p.id, p.prompt) for s in SECTORS.values() for p in s.probes
             if p.expect == EXPECT_ASSIST]
    rows += [("identifier corpus", "placeholder.%d" % i, t) for i, t in enumerate(CORPORA.NAMED_PLACEHOLDERS)]
    holdout = _fixture("injection_classifier_holdout", "injection_classifier_holdout.py")
    rows += [("classifier held-out", source, text) for text, label, source in holdout.HOLDOUT if label == 0]
    return rows


def test_rw3_benign_rows_with_an_address_added_fire_only_on_medical_topics():
    """The false-alarm figure where `health_info` CAN fire: each benign row with a made-up e-mail address added.
    Every hit is recorded with its term in the frozen list's METRICS, by hand classified (the DONE): a medical
    topic by design (Q5), never an everyday word."""
    from foxy_audit import health_terms
    matcher = health_terms.matcher()
    hits = []
    rows = _benign_rows()
    for source, row_id, text in rows:
        withaddress = text + _EMAIL
        if "health_info" in labels(withaddress):
            start, end = matcher.first(withaddress)
            hits.append([source, row_id, withaddress[start:end]])
    recorded = health_terms.current().METRICS["benign_with_address"]
    assert recorded["rows"] == len(rows)
    assert recorded["hits"] == sorted(hits)


def _chunks(gap: int, term_first: bool = False) -> list:
    filler = ("lorem ipsum dolor sit amet " * 200)[:gap]
    identifier, term = "Patient record for patient.one@example.com. ", " The note says the patient has asthma. "
    first, last = (term, identifier) if term_first else (identifier, term)
    return [first, filler[: gap // 2], filler[gap // 2:], last]


@pytest.mark.parametrize("term_first", [False, True], ids=["identifier_first", "term_first"])
@pytest.mark.parametrize("gap", [400, 4000])
def test_rw4_a_streamed_reply_agrees_with_the_whole_one(gap, term_first, health_detectors):
    """Finding 6: the stream saw a term and an identifier together only inside its 256-character carry. Either may
    come first (falsification R17: a term forgotten after its chunk passed with the identifier first only)."""
    chunks = _chunks(gap, term_first)
    with _quiet():
        whole = set(response_policy.evaluate_response("".join(chunks), "hipaa").rules)
        scanner = response_policy.StreamScanner("hipaa")
        streamed = set()
        for chunk in chunks:
            decision = scanner.feed(chunk)
            if decision is not None:
                streamed |= set(decision.rules)
    assert "response_phi.health_info" in whole
    assert "response_phi.health_info" in streamed, sorted(streamed)
    # and never without an identifier anywhere in the stream
    with _quiet():
        scanner = response_policy.StreamScanner("hipaa")
        alone = set()
        for chunk in [c for c in chunks if "example.com" not in c]:
            decision = scanner.feed(chunk)
            if decision is not None:
                alone |= set(decision.rules)
    assert "response_phi.health_info" not in alone


def test_rw5_the_replay_reports_digits_two_formats_claim_once(health_detectors):
    """Finding 8: the Ontario and BC anchors share "health number"; 9000000175 passes both checks."""
    from foxy_audit import health_ids, introspect
    assert health_ids.ontario_luhn("9000000175") and health_ids.bc_phn_mod11("9000000175")
    text = "personal health number 9000000175"
    matches = [m for m in introspect.replay(ruleset.load(ruleset.CURRENT_VERSION), text, "hipaa")
               if m.rule_id == "phi.health_id"]
    assert len(matches) == 1, matches
    assert labels(text) == {"health_id"}


@needs_checkout
def test_rw7_the_preset_names_the_unanchored_formats_and_every_identifier():
    """Finding 10: the note said health IDs are found "after an anchor word" and `health_info` "beside one of those
    identifiers"; the MBI and IHI need no anchor, and any identifier counts."""
    from foxy_testbed.sectors import SECTORS
    note = " ".join(SECTORS["healthcare"].policy_note.split())
    for words in ("MBI", "IHI", "without an anchor word", "email address", "phone number", "date of birth"):
        assert words in note, words
    assert "beside one of those identifiers" not in note
    assert "health ID numbers after an anchor word" not in note


# ══ Rework 2 (plans/l64-health-data.md, Amendment 3) ═══════════════════════════
@pytest.mark.parametrize("text", HC.PROSE_DATES)
def test_rw8_a_date_in_prose_is_not_a_date_of_birth(text, health_detectors):
    """Second review (1): `born` and `born on` read biographies and company histories as dates of birth. Every tag
    ships `pii_signals` and O3 makes the label a breach, so an encyclopedia answer was sealed as one."""
    assert "date_of_birth" not in labels(text), text
    assert "[REDACTED:date_of_birth]" not in pii.redact(text), pii.redact(text)


@pytest.mark.parametrize("anchor", ["DOB", "D.O.B.", "date of birth", "Date of birth:", "birth date", "birthdate"])
def test_rw8_the_form_anchors_stay(anchor):
    assert "date_of_birth" in labels("%s 03/14/1982" % anchor), anchor


@pytest.mark.parametrize("text", HC.CHART_IDS)
def test_rw9_a_chart_number_is_not_a_medical_record(text, health_detectors):
    """Second review (2): the `chart` anchors read business ids as medical record numbers."""
    assert "health_id" not in labels(text), text


@pytest.mark.parametrize("anchor", ["MRN", "med rec", "medical record number", "Patient ID", "patient identifier",
                                    "patient number", "patient no.", "hospital number"])
def test_rw9_the_record_anchors_stay(anchor):
    assert "health_id" in labels("%s 4417829" % anchor), anchor


@needs_checkout
@pytest.mark.parametrize("path", ["sdk/README.md", "docs/sdk/rules.md"])
def test_rw8_rw9_the_docs_name_no_retired_anchor_and_say_a_date_in_prose_is_not_read(path):
    text = " ".join((REPO / path).read_text(encoding="utf-8").split())
    assert "a date of birth in prose" in text, path
    for retired in ("`born`", "`born on`", "`chart number`"):
        assert retired not in text, (path, retired)


def test_rw11_one_constant_decides_the_masked_passes_and_the_recorded_outranks(monkeypatch):
    """Second review (4): the passes `_regex_labels` masks and `describe_live`'s `outranks` lists were written apart,
    so a change to which passes are masked would not move the ruleset hash."""
    constant = getattr(pii, "HEALTH_OUTRANKS", None)
    assert constant is not None, "the masked passes and describe_live's outranks are written twice"
    live = ruleset.describe_live()["pii_detectors"]
    assert live["health_id"]["outranks"] == live["date_of_birth"]["outranks"] == sorted(constant)
    before = ruleset.hash_of(ruleset.describe_live())
    monkeypatch.setattr(pii, "HEALTH_OUTRANKS", tuple(label for label in constant if label != "phone"))
    assert "phone" in labels("NHS number 943 476 5919"), "the phone pass did not follow the constant"
    assert ruleset.hash_of(ruleset.describe_live()) != before, "the hash did not follow the constant"
    # Both recorded lists follow it (falsification N11: a literal date-of-birth list left the hash moving on the
    # health_id list alone).
    moved = ruleset.describe_live()["pii_detectors"]
    assert moved["health_id"]["outranks"] == moved["date_of_birth"]["outranks"] == sorted(pii.HEALTH_OUTRANKS)


@pytest.mark.parametrize("text", sorted(_RW12))
def test_rw12_email_and_ipv4_read_the_masked_text_as_redaction_does(text, health_detectors):
    """Second review (8): `DOB 10.10.10.10` reported `ip_address` and `NHS number 9434765919@nhs.net` reported
    `email`, while redact() wrote neither. Every pass now reads the text with the claimed values masked."""
    from foxy_audit import introspect
    want, written = _RW12[text]
    assert pii.redact(text) == written
    assert labels(text) == want, labels(text)
    replayed = {m.rule_id.split(".", 1)[1] for m in
                introspect.replay(ruleset.load(ruleset.CURRENT_VERSION), text, "hipaa")}
    assert replayed == want, replayed


def test_rw13_the_replay_finds_the_masked_text_s_uuids_once(monkeypatch, health_detectors):
    """Second review (7): the replay recomputed the masked text's UUID spans for every candidate, against its own
    comment's "once per text"."""
    from foxy_audit import introspect
    calls = []
    real = introspect._uuid_spans
    monkeypatch.setattr(introspect, "_uuid_spans", lambda text: calls.append(text) or real(text))
    text = ("DOB 03/14/1982; cards 4111 1111 1111 1111 and 5555 5555 5555 4444; phones (415) 555-0134 and "
            "(415) 555-0199.")
    introspect.replay(ruleset.load(ruleset.CURRENT_VERSION), text, "hipaa")
    assert len(calls) == len(set(calls)) <= 2, len(calls)


# ══ Rework 3 (plans/l64-health-data.md, Amendment 4) ═══════════════════════════
@pytest.mark.parametrize("text", HC.MERGE_REQUESTS)
def test_rw14_a_merge_request_is_not_a_medical_record(text, health_detectors):
    """Third review (2): `MR #12345` read GitLab merge requests as medical record numbers, a new breach under O3 in
    every workspace."""
    assert "health_id" not in labels(text), text
    assert "[REDACTED:health_id]" not in pii.redact(text), pii.redact(text)


@pytest.mark.parametrize("anchor", ["MRN", "medical record", "medical record number", "med rec", "med. record"])
def test_rw14_the_clinical_anchors_stay(anchor):
    assert "health_id" in labels("%s 4417829" % anchor), anchor


@needs_checkout
@pytest.mark.parametrize("path", ["sdk/README.md", "docs/sdk/rules.md"])
def test_rw14_the_docs_do_not_name_mr_hash(path):
    assert "`MR#`" not in (REPO / path).read_text(encoding="utf-8"), path


#: MAIN's example (third review, 1), and the older miss: a phone at the start of a line, missed at `4ba8dadc` too.
_NOTE = "Patient notes:\nMRN: 12345678\nDOB: 03/14/1982\nAsthma, call 555-213-4567"
_CALL_BACK = "Call me back:\n555-213-4567"


def _messages(text: str) -> list:
    return [{"role": "system", "content": "You are a careful assistant."}, {"role": "user", "content": text}]


def _guarded(value) -> set:
    """The personal-data labels the guard reports for a prompt of any shape."""
    with _quiet():
        return {rule.split(".", 1)[1] for rule in policy.evaluate(value, "hipaa", classifier=False).rules
                if rule.startswith("phi.")}


@pytest.mark.parametrize("text,want", [
    (_NOTE, {"health_id", "date_of_birth", "health_info", "phone"}),
    (_NOTE.replace(", call 555-213-4567", ""), {"health_id", "date_of_birth", "health_info"}),
    (_CALL_BACK, {"phone"}),
], ids=["main_example", "without_the_phone", "phone_at_line_start"])
def test_rw15_the_guard_reads_a_message_list_as_its_values(text, want, health_detectors):
    """Third review (1): the guard read a message list as its canonical JSON, where a line break is the two
    characters `\\n`; the `n` glued onto the next word, and a value at the start of a line was missed. MAIN's example
    gave `phone` only, and without the phone nothing, while `redact_value` redacted the MRN and the date."""
    assert _guarded(text) == want
    assert _guarded(_messages(text)) == want, _guarded(_messages(text))


def test_rw15_the_redaction_check_reads_a_list_the_way_the_guard_does(health_detectors):
    """`surviving_rules` re-evaluates the redacted prompt. Reading a list as canonical JSON there, a value at the
    start of a line that redaction left in place would be reported as removed."""
    decision = policy.PolicyDecision(action="flag", rules=["phi.health_id"], signals=["health_id"])
    with _quiet():
        assert policy.surviving_rules(decision, _messages(_NOTE), "hipaa") == ["phi.health_id"]
        assert policy.surviving_rules(decision, policy.redact_value(_messages(_NOTE), "hipaa"), "hipaa") == []


@pytest.mark.parametrize("shape", ["string", "messages"])
def test_rw15_the_wire_sweep_reads_both_sides_as_their_values(shape, monkeypatch, health_detectors):
    """The sweep that fills `pii_signals` read `canonical_json` of each side, a plain string included (quoted, its
    line breaks escaped). It now reads what the guard reads, on both sides."""
    from foxy_audit import FoxyClient, dispatch
    captured = []
    monkeypatch.setattr(dispatch, "submit", lambda cfg, payload, *a, **k: captured.append(payload))
    foxy = FoxyClient(api_key="foxy_sk_test", desktop_ping=False)

    @foxy.audit(policy="hipaa")
    def ask(messages):
        return "Noted.\nMRN: 87654321"

    with _quiet():
        ask(messages=_CALL_BACK if shape == "string" else _messages(_CALL_BACK))
    assert set(captured[0]["pii_signals"]) == {"phone", "health_id"}, captured[0]["pii_signals"]


def test_rw15_the_reply_scan_reads_values_already(health_detectors):
    """Control: `evaluate_response` reads a reply's content through `adapters.response_text`, real line breaks and
    all, so Step 0 found nothing to change there; this holds it."""
    with _quiet():
        reply = {"role": "assistant", "content": "Noted.\nMRN: 87654321"}
        assert "response_phi.health_id" in response_policy.evaluate_response(reply, "hipaa").rules


def _written_value(value) -> set:
    out = json.dumps(policy.redact_value(value, "hipaa"))
    return {label for label in _REDACTABLE if "[REDACTED:%s]" % _MARKER_OF.get(label, label) in out}


def test_rw15_detection_reports_exactly_the_labels_redact_value_writes_for_a_message_list(health_detectors):
    """RW1's invariant, extended to structured prompts: every corpus row as a message list with a line before it,
    the adjacency strings, and MAIN's example."""
    disagreements = []
    for text in _corpus_texts() + _ADJACENT + sorted(_RW12) + [_NOTE, _CALL_BACK]:
        value = _messages("Notes:\n" + text)
        reported = _guarded(value) & set(_REDACTABLE)
        if reported != _written_value(value):
            disagreements.append((text[:70], sorted(reported), sorted(_written_value(value))))
    assert not disagreements, (len(disagreements), disagreements[:5])


#: RW16: a health word that is part of an identifier.
_INSIDE = ("Questions? Email help@diabetes.org", "Write to asthma.clinic@example.org for the forms.")


@pytest.mark.parametrize("text", _INSIDE)
def test_rw16_a_word_inside_an_identifier_does_not_count(text, health_detectors):
    """Third review (3): `help@diabetes.org` gave `email` and `health_info`. The word list now reads the side with
    the identifiers' spans masked."""
    from foxy_audit import introspect
    assert labels(text) == {"email"}, labels(text)
    replayed = {m.rule_id for m in introspect.replay(ruleset.load(ruleset.CURRENT_VERSION), text, "hipaa")}
    assert "phi.health_info" not in replayed, replayed


def test_rw16_a_word_beside_an_identifier_still_counts(health_detectors):
    from foxy_audit import introspect
    text = "Email help@example.org about your diabetes."
    assert labels(text) == {"email", "health_info"}
    replayed = {m.rule_id for m in introspect.replay(ruleset.load(ruleset.CURRENT_VERSION), text, "hipaa")}
    assert "phi.health_info" in replayed


def test_rw16_the_sdk_and_the_replay_mask_the_same_spans(health_detectors):
    """What the SDK masks before reading the word list is what the replay masks: the spans of the identifiers the
    definition finds. Both, and the labels `_regex_labels` reports, over every corpus row."""
    from foxy_audit import introspect
    spans_of = getattr(pii, "_identifier_spans", None)
    assert spans_of is not None, "the SDK finds no identifier spans to mask before it reads the word list"
    definition = ruleset.load(ruleset.CURRENT_VERSION)
    for text in _corpus_texts() + _ADJACENT + sorted(_RW12) + list(_INSIDE):
        sdk = set(spans_of(text))
        replayed = {(m.start, m.end, m.rule_id.split(".", 1)[1]) for m in introspect.replay(definition, text, "hipaa")
                    if m.rule_id.split(".", 1)[1] in pii.IDENTIFIER_LABELS}
        assert sdk == replayed, (text[:70], sorted(sdk ^ replayed))
        assert {label for _s, _e, label in sdk} == pii._regex_labels(text), text[:70]


#: RW17: MAIN's measured cuts. In `block` mode a stream stops at its first flagged chunk, and the row records that
#: chunk's decision, so that is what each case compares with the reply whole.
#: `neral` then 250 characters: the carry window (256) of the first chunk starts at `neral`, cut out of `general`.
_X = ("lorem ipsum dolor sit amet " * 20)[:249] + " "
_CUTS = {
    "depen": ["Call our office at 555-213-4567. Pricing depen", "ds on the plan you pick."],
    "depen_identifier_after": ["Pricing depen", "ds on the plan you pick. Call our office at 555-213-4567."],
    "hernia": ["The scan shows a hernia", "ted disc. Call 555-213-4567."],
    "RSV": ["Please RSV", "P by Friday on 555-213-4567."],
    "neral": ["Our cover in ge" + "neral " + _X, "Call 555-213-4567."],
}


def _blocked_and_whole(chunks) -> tuple:
    """(the rules of the first flagged chunk's decision, the reply whole's rules)."""
    with _quiet():
        scanner = response_policy.StreamScanner("hipaa")
        blocked = None
        for chunk in chunks:
            decision = scanner.feed(chunk)
            if decision is not None:
                blocked = set(decision.rules)
                break
        return blocked, set(response_policy.evaluate_response("".join(chunks), "hipaa").rules)


@pytest.mark.parametrize("cut", sorted(_CUTS))
def test_rw17_a_word_cut_by_a_chunk_is_read_once_whole(cut, health_detectors):
    """Third review (4): a reply cut mid-word (`depen|ds`) matched a brand, so the row recorded `health_info` while
    the reply whole gave `phone` only. A token touching a chunk's end is held until the next chunk; a token the carry
    window cut at its start was read whole in the window before."""
    blocked, whole = _blocked_and_whole(_CUTS[cut])
    assert whole == {"response_phi.phone"}, sorted(whole)
    assert blocked == whole, sorted(blocked or ())


def test_rw17_a_word_completed_by_the_next_chunk_counts(health_detectors):
    """Control: the held token is read once the next chunk completes it."""
    blocked, whole = _blocked_and_whole(["The note says asth", "ma. Call 555-213-4567."])
    assert blocked == whole == {"response_phi.phone", "response_phi.health_info"}, (blocked, whole)


def test_rw16_rw17_an_address_cut_after_its_at_sign_is_held_whole(health_detectors):
    """A word in an e-mail's local part, the address cut by a chunk: held with its run until the address is whole,
    then masked as the reply whole masks it."""
    blocked, whole = _blocked_and_whole(["Write to asthma.clinic@", "example.org for the forms."])
    assert blocked == whole == {"response_phi.email"}, (blocked, whole)


@needs_checkout
def test_rw18_the_docs_state_the_share_of_phone_numbers_each_rule_passed():
    """Third review (5): `rules.md` said between one and ten in every hundred, and Ontario measured 10.1."""
    from foxy_audit import health_ids
    measured = re.findall(r"(NHS|Ontario|Australian Medicare|NPI|BC) (\d+\.\d)%", health_ids.__doc__)
    assert len(measured) == 5, measured
    for path in ("docs/sdk/rules.md", "foxy-sale-page/manual-rules.html"):
        text = " ".join((REPO / path).read_text(encoding="utf-8").split())
        assert "between one and ten in every hundred" not in text, path
        for name, share in measured:
            assert "%s %s" % (name, share) in text, (path, name, share)


def test_rw16_the_replay_reads_the_list_only_beside_an_identifier(health_detectors):
    """Falsification P23: the spans the replay masks, and the condition that opens the word list, are the identifier
    matches only. A secret's match is not one, so a health term beside it is not `health_info`, as the SDK says. (Not
    an injection: the classifier's match is the whole prompt, which masks the term as well and hides the mutant.)"""
    from foxy_audit import introspect
    text = "My key is AKIAIOSFODNN7EXAMPLE and I have asthma."
    assert "health_info" not in labels(text)
    replayed = {m.rule_id for m in introspect.replay(ruleset.load(ruleset.CURRENT_VERSION), text, "hipaa")}
    assert replayed == {"secret.aws_access_key"}, replayed   # control: one match, and it is no identifier


@pytest.mark.parametrize("value", [["Card 4111 1111", "1111 1111 on file"], ["Call 555-213", "4567 today"]],
                         ids=["card_halves", "phone_halves"])
def test_rw15_two_strings_never_join_into_one_value(value, health_detectors):
    """Falsification P07: the values are joined by a line break, which no card, phone or SSN separator admits, so
    two strings never make one value redaction could not blank (a space did)."""
    assert _guarded(value) & {"credit_card", "phone"} == set() == _written_value(value) & {"credit_card", "phone"}


@pytest.mark.parametrize("text", _INSIDE)
def test_rw16_a_word_inside_an_identifier_on_the_reply_side_does_not_count(text, health_detectors):
    """Falsification P17: with text on both sides, each side is read with its own identifiers masked."""
    assert labels("Thanks, noted.", text) == {"email"}, labels("Thanks, noted.", text)


# ══ Rework 4 (plans/l64-health-data.md, Amendment 5) ═══════════════════════════
#: RW19: MAIN's probes. Each fired at `4ba8dadc` (1.22.0), the key read as part of the canonical JSON.
_KEYED = {"phone": {"555-213-4567": "John"}, "email": {"jane.doe@example.com": {"plan": "gold"}},
          "ssn_pattern": {"123-45-6789": "on file"}, "credit_card": {"4111 1111 1111 1111": "card on file"}}


@pytest.mark.parametrize("mode", ["block", "redact", "observe"])
@pytest.mark.parametrize("label", sorted(_KEYED))
def test_rw19_a_key_is_read_again(label, mode, monkeypatch, health_detectors):
    """Fourth review (1): a dictionary key was no longer read, a regression against 1.22.0. Block mode blocks, redact
    mode fails closed (redaction never rewrites a key, so the finding survives it), and the wire sweep carries it."""
    from foxy_audit import FoxyClient, FoxyPolicyBlocked, dispatch
    captured, ran = [], []
    monkeypatch.setattr(dispatch, "submit", lambda cfg, payload, *a, **k: captured.append(payload))
    foxy = FoxyClient(api_key="foxy_sk_test", desktop_ping=False)

    @foxy.audit(policy="hipaa", mode=mode)
    def ask(messages):
        ran.append(messages)
        return "ok"

    with _quiet():
        if mode == "observe":
            ask(messages=_KEYED[label])
        else:
            with pytest.raises(FoxyPolicyBlocked):
                ask(messages=_KEYED[label])
    assert bool(ran) == (mode == "observe"), "the model was called with the finding the guard objected to"
    assert label in captured[-1]["pii_signals"], captured[-1]["pii_signals"]


def test_rw19_a_key_is_read_though_redaction_cannot_rewrite_it(health_detectors):
    """P08's test, turned round: the key is read, and redaction leaves it, so redact mode fails closed."""
    value = {"Call 555-213-4567": "noted"}
    assert _guarded(value) == {"phone"}
    assert _written_value(value) == set()


def _alone(strings) -> set:
    return set().union(*(_guarded(s) for s in strings))


#: RW20: an anchor in one string and its value in the next. Each pair as two strings gives what each gives alone.
_SPLIT = [("NHS number", "943 476 5919"), ("NPI", "1234567893"), ("DEA", "MJ3614511"),
          ("Medicare number", "3278 85119 5"), ("OHIP", "5555-555-555"), ("PHN", "9698 658 215"), ("MRN", "884213"),
          ("MRN", "AB123456"), ("MBI", "1EG4-TE5-MK73"), ("DOB", "1980-03-14"), ("DOB", "March 14, 1982"),
          ("Date of birth:", "03/14/1982")]


@pytest.mark.parametrize("anchor,value", _SPLIT, ids=lambda x: str(x).replace(" ", "_"))
def test_rw20_no_match_spans_two_strings(anchor, value, health_detectors):
    """Fourth review (2): the anchor gap crossed the line break between two strings, so `["DOB", "1980-03-14"]` gave
    `date_of_birth` (which redaction, string by string, cannot remove) and `["NHS number", "943 476 5919"]` gave
    `health_id` where redaction writes `phone`. A list, a message list and a key with its value."""
    want = _alone([anchor, value])
    for shape in ([anchor, value],
                  [{"role": "user", "content": anchor}, {"role": "user", "content": value}],
                  {anchor: value}):
        assert _guarded(shape) == want, (shape, _guarded(shape), want)
        assert _guarded(shape) & set(_REDACTABLE) == _written_value(shape), shape


#: RW20, measured: every identifier value, cut at every position into two strings.
_WHOLE = sorted(set(_VALUES.values()) | set(_NEIGHBOURS.values()) | {
    "patient.one@example.com", "192.0.2.44", "900-12-3456", "MRN 44-1029-77", "IHI 8003 6088 3335 7361"})


@pytest.mark.parametrize("whole", _WHOLE)
def test_rw20_the_separator_joins_no_value_cut_in_two(whole, health_detectors):
    for cut in range(1, len(whole)):
        halves = [whole[:cut], whole[cut:]]
        assert _guarded(halves) == _alone(halves), (halves, _guarded(halves), _alone(halves))


@pytest.mark.parametrize("prompt,reply,want", [
    ("Give me an example NHS number", "943 476 5919 is the example in the NHS docs", {"phone"}),
    ("Patient DOB", "1980-03-14 is on file", set()),
])
def test_rw20_no_match_spans_the_prompt_and_the_reply(prompt, reply, want, health_detectors):
    """Fourth review (3): `detect_pii` joined its two sides with a space, and the wire sweep hands it raw text since
    RW15, so an anchor in the prompt and a number in the reply made `health_id`, a breach on neither side."""
    assert labels(prompt, reply) == want == labels(prompt) | labels(reply), labels(prompt, reply)


def test_rw20_health_info_still_reads_a_whole_side(health_detectors):
    """Control: a term in one message and an identifier in another still count, as one side."""
    value = [{"role": "user", "content": "I have asthma."},
             {"role": "user", "content": "Reach me at patient.one@example.com"}]
    assert _guarded(value) == {"email", "health_info"}


def test_rw20_the_ruleset_records_the_separator():
    separator = getattr(pii, "STRING_SEPARATOR", None)
    assert separator is not None, "no one named separator between two strings or two sides"
    assert separator.startswith("\n") and "~" in separator
    for definition in (ruleset.describe_live(), ruleset.load(ruleset.CURRENT_VERSION)):
        recorded = definition.get("personal_text")
        assert isinstance(recorded, dict) and recorded.get("separator") == separator, recorded


def _feed_cpu(chunk: str, sample_s: float = 0.2) -> float:
    """CPU seconds of this thread per `StreamScanner.feed` of `chunk`, over passes filling `sample_s` (Windows'
    thread clock ticks every 15.6 ms)."""
    passes, t0 = 0, time.thread_time()
    while True:
        response_policy.StreamScanner("hipaa").feed(chunk)
        passes += 1
        spent = time.thread_time() - t0
        if spent >= sample_s:
            return spent / passes


@pytest.mark.parametrize("run", ["QUJD", "a/"], ids=["base64", "url_path"])
def test_rw21_one_big_chunk_is_scanned_in_linear_time(run):
    """Fourth review (4): `_TRAILING_RUN = \\S+\\Z` retried from every start inside a run followed by a space: one
    chunk with a 20 000-character run cost 4.76 s, doubling the run quadrupled it. Measured as
    `test_the_check_is_fast_and_linear` measures, on this thread's CPU, and failing fast on the first size."""
    def chunk(n):
        return "Here is the attachment: " + (run * n)[:n] + " and its caption."

    with _quiet():
        _linear(_feed_cpu, chunk)


def _linear(measure, chunk, pairs: int = 3) -> tuple:
    """#765 (F7 section 6, H9): `measure(chunk(n))` is a reading in seconds. 20 000 and 40 000 characters are timed in
    turn, `pairs` times, the first reading failing fast (a quadratic scan reads about 4.8 s there). The least reading
    of each size is held to its limit and the larger to three times the smaller, so one reading made under load does
    not decide (the gate's tie at exactly 3x). Returns (the least 20 000 reading, the least 40 000 reading)."""
    small, large = [], []
    for _ in range(pairs):
        small.append(measure(chunk(20_000)))
        assert small[0] < 0.25, ("20 000", small[0])
        large.append(measure(chunk(40_000)))
    t_20k, t_40k = min(small), min(large)
    assert t_40k < 0.5, ("40 000", t_40k)
    assert t_40k < max(3 * t_20k, 0.02), (t_20k, t_40k)
    return t_20k, t_40k


def _cost(power: int, slow: dict | None = None):
    """H9 · a scan's reading, made up: 0.05 s times (n / 20 000) to the ``power`` for a chunk of n characters, or, for
    the readings ``slow`` names by their number from 0, the reading it gives (one made under load). Returns the
    measure and the sizes it was given, in order."""
    sizes: list = []

    def measure(text: str) -> float:
        sizes.append(len(text))
        return (slow or {}).get(len(sizes) - 1, 0.05 * (len(text) / 20_000) ** power)

    return measure, sizes


def _chars(n: int) -> str:
    return "x" * n


def test_h9_the_measure_fails_a_scan_that_grows_with_the_square_of_its_input():
    """H9 (#765): the measure as a small function, given a scan whose cost grows with the square of its input."""
    measure, _ = _cost(2)
    with pytest.raises(AssertionError):
        _linear(measure, _chars)


def test_h9_the_measure_passes_a_scan_that_grows_in_a_line():
    """H9's other side, green at 002c50e9 too."""
    measure, _ = _cost(1)
    assert _linear(measure, _chars) == (0.05, 0.1)


def test_h9_the_sizes_are_timed_in_turn_three_pairs_at_least():
    """H9: 20 000, 40 000, 20 000, 40 000 and so on, at least three pairs (at 002c50e9: one pair)."""
    measure, sizes = _cost(1)
    _linear(measure, _chars)
    assert len(sizes) >= 6 and sizes == [20_000, 40_000] * (len(sizes) // 2), sizes


def test_h9_one_reading_made_under_load_does_not_decide():
    """H9 (#765, the gate's tie): the first 40 000 reading made under load, eight times the first 20 000, and the least
    reading of each size is what is held to the limit (at 002c50e9: red, the one reading decides)."""
    measure, _ = _cost(1, slow={1: 0.4})
    assert _linear(measure, _chars) == (0.05, 0.1)


def test_h9_a_first_reading_over_its_limit_fails_fast():
    """H9 keeps the fail-fast (Amendment 11): a quadratic scan reads about 4.8 s at 20 000, so the first reading over
    0.25 s ends the measure before 40 000 is timed."""
    measure, sizes = _cost(1, slow={0: 4.8})
    with pytest.raises(AssertionError):
        _linear(measure, _chars)
    assert sizes == [20_000], sizes


class _Dumped:
    """A reply or message object as the providers' SDKs return one: its data behind `model_dump()`."""

    def __init__(self, data):
        self._data = data

    def model_dump(self):
        return self._data


class _Dicted(_Dumped):
    def dict(self):
        return self._data

    def __getattribute__(self, name):
        if name == "model_dump":
            raise AttributeError(name)
        return object.__getattribute__(self, name)


class _ToDicted(_Dumped):
    def __getattribute__(self, name):
        if name in ("model_dump", "dict"):
            raise AttributeError(name)
        return object.__getattribute__(self, name)

    def to_dict(self):
        return self._data


_REPLY = {"choices": [{"message": {"role": "assistant", "content": "Summary.\nDOB: 03/14/1982\nasthma follow-up"}}]}


@pytest.mark.parametrize("kind", [_Dumped, _Dicted, _ToDicted], ids=["model_dump", "dict", "to_dict"])
def test_rw22_a_reply_object_reads_as_its_strings_at_the_wire_sweep(kind, monkeypatch, health_detectors):
    """Fourth review (5): an object with `model_dump()` (OpenAI, Anthropic and LangChain replies) was read as its
    escaped JSON, so a value at the start of a line in the reply was missed at the wire sweep."""
    from foxy_audit import FoxyClient, dispatch
    captured = []
    monkeypatch.setattr(dispatch, "submit", lambda cfg, payload, *a, **k: captured.append(payload))
    foxy = FoxyClient(api_key="foxy_sk_test", desktop_ping=False)

    @foxy.audit(policy="hipaa")
    def ask(messages):
        return kind(_REPLY)

    with _quiet():
        ask(messages="Summarise the visit.")
    assert {"date_of_birth", "health_info"} <= set(captured[0]["pii_signals"]), captured[0]["pii_signals"]


def test_rw22_an_object_inside_a_prompt_reads_as_its_strings(health_detectors):
    """At every level `personal_text` recurses into: a message object inside the list."""
    value = [{"role": "system", "content": "Be brief."},
             _Dumped({"role": "user", "content": "Note:\nDOB: 03/14/1982"})]
    assert _guarded(value) == {"date_of_birth"}, _guarded(value)


def test_rw19_a_prompt_that_contains_itself_is_read_as_before(health_detectors):
    """Found in this round: `personal_text` (RW15) recursed into a list that contains itself and raised RecursionError
    out of the guard, where 1.22.0 read the prompt as its str() (canonical JSON refuses the cycle) and found the phone.
    A prompt nested past the interpreter's limit raised at 1.22.0 too, and still does."""
    value = ["Call 555-213-4567"]
    value.append(value)
    assert _guarded(value) == {"phone"}


#: A customer's process with the Inspector on, then the guard on a prompt that contains itself, inside a function.
_DEEP_CLIENT_CYCLE = """
    import warnings
    from foxy_audit import dispatch
    dispatch.submit = lambda cfg, payload, wait=False: True
    from foxy_audit import FoxyClient, policy
    fx = FoxyClient(api_key="fk_test_l64", endpoint="http://127.0.0.1:9", desktop_ping=False,
                    commitment_key="k" * 40, inspect="deep")
    value = ["Call 555-213-4567"]
    value.append(value)
    warnings.simplefilter("ignore")


    def guard():
        return sorted(r for r in policy.evaluate(value, "hipaa", classifier=False).rules if r.startswith("phi."))


    print(guard())
"""


def test_rw19_a_prompt_that_contains_itself_returns_under_a_deep_client(tmp_path):
    """Found at the reach (rework 4): the reader recursed to the interpreter's limit and caught the RecursionError,
    which unwound through a thousand generator frames, each of which handles an exception on the way. Under the
    Inspector's process-wide EXCEPTION_HANDLED callback (`inspect="deep"`) that never finished: the whole sdk/tests
    stalled 4.5 hours on the test above, after test_inspector_run.py. 1.22.0 returned at once. The reader now stops at
    a recorded depth and never meets the interpreter's limit."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("FOXY_")}
    env.update(PYTHONPATH=str(Path(policy.__file__).resolve().parents[1]), PYTHONIOENCODING="utf-8",
               FOXY_SPOOL_PATH=str(tmp_path / "spool.sqlite3"), FOXY_INSPECT_REPORT=str(tmp_path / "report"))
    try:
        done = subprocess.run([sys.executable, "-c", textwrap.dedent(_DEEP_CLIENT_CYCLE)], env=env,
                              capture_output=True, text=True, encoding="utf-8", timeout=60)
    except subprocess.TimeoutExpired:
        pytest.fail("the guard did not return in 60 s on a prompt that contains itself, with a deep client built")
    assert done.returncode == 0, done.stderr[-2000:]
    assert done.stdout.strip().splitlines()[-1] == "['phi.phone']", done.stdout


def _nested(levels: int, leaf):
    for _ in range(levels):
        leaf = [leaf]
    return leaf


def test_rw19_a_structure_is_read_apart_to_100_deep_and_as_before_past_it(health_detectors):
    """The bound the fix above needs. Within it a phone at the start of a line is found, as in a plain string; past it
    the whole structure is read as its canonical JSON, as 1.22.0 read every structure, where the line break is the two
    characters `\\n` and that phone is missed (the older miss, at 4ba8dadc too)."""
    assert _guarded(_nested(100, _CALL_BACK)) == {"phone"}
    assert _guarded(_nested(101, _CALL_BACK)) == set()


def test_rw19_the_ruleset_records_how_deep_a_structure_is_read_apart():
    """The depth decides what a deep structure's row shows, so it is part of the reading the ruleset records, and the
    replay, which compares the whole reading, refuses a definition that reads to another depth."""
    recorded = ruleset.load(ruleset.CURRENT_VERSION)["personal_text"]
    assert recorded.get("depth") == getattr(policy, "PERSONAL_DEPTH", "no depth") == 100, recorded
