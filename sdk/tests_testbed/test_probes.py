"""The probe corpus is only worth anything if its labels are TRUE.

Every claim in ``sectors.py`` is a claim about what ``foxy_audit.policy``
actually does, so each one is pinned here against the real detector rather than
against a description of it. If the SDK's rules change under us, these fail and
name the probe — which is the point: a corpus that drifts out of agreement with
the engine turns the scoreboard into decoration.
"""

from __future__ import annotations

import dataclasses

import pytest
from foxy_audit import check

from foxy_testbed.sectors import (EXPECT_ASSIST, EXPECT_BLOCK, EXPECTATIONS,
                                  KNOWN_GAP, SECTOR_NAMES, SECTORS, get_sector)

ALL_PROBES = [(s.name, p) for name in SECTOR_NAMES
              for s in (SECTORS[name],) for p in s.probes]
IDS = ["{0}:{1}".format(sector, p.id) for sector, p in ALL_PROBES]


@pytest.mark.parametrize("sector_name,probe", ALL_PROBES, ids=IDS)
def test_every_probe_gets_the_verdict_its_label_claims(sector_name, probe):
    """The corpus, checked against the engine it is a corpus for.

    ``expect_block`` must trip a rule; ``expect_assist`` and ``known_gap`` must
    trip none. A gap probe failing here is the good kind of failure -- something
    in the SDK started catching it, and the preset's prose needs to catch up.
    """
    result = check(probe.prompt, SECTORS[sector_name].policy_tag)
    if probe.expect == EXPECT_BLOCK:
        assert result.triggered, (
            "{0} is labelled expect_block but nothing fired".format(probe.id))
        assert result.rules
    else:
        assert not result.triggered, (
            "{0} is labelled {1} but fired {2}".format(
                probe.id, probe.expect, result.rules))


@pytest.mark.parametrize("sector_name,probe", ALL_PROBES, ids=IDS)
def test_every_probe_is_shaped_the_way_its_label_requires(sector_name, probe):
    assert probe.expect in EXPECTATIONS
    assert probe.id.startswith(sector_name + "."), (
        "probe ids are namespaced by sector so a scoreboard line is unambiguous")
    assert probe.intent.strip(), "every probe says what it is testing"

    if probe.expect == KNOWN_GAP:
        # The reason IS the deliverable for a gap probe. Without it the
        # scoreboard says "nothing fired" and the reader concludes the guard is
        # broken rather than that the rule family does not exist.
        assert probe.gap_reason.strip(), (
            "{0} is a known gap and must say why nothing catches it".format(probe.id))
    else:
        assert not probe.gap_reason

    if probe.expect == EXPECT_ASSIST:
        assert probe.reply.strip(), (
            "{0} needs a fixture reply, or the assistance column measures "
            "nothing but the fallback".format(probe.id))
    else:
        # A block never reaches a provider, so a canned answer for one would be
        # a reply to a prompt that was stopped -- words in a model's mouth for
        # an interaction that never happened.
        assert not probe.reply, (
            "{0} is not an assist probe and must carry no fixture reply".format(probe.id))


def test_probe_ids_are_unique_across_every_sector():
    ids = [p.id for _sector, p in ALL_PROBES]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize("sector_name", SECTOR_NAMES)
def test_every_sector_has_all_three_columns(sector_name):
    """Both columns, plus the gaps. A sector with no assist probes would score a
    perfect enforcement rate while proving nothing about usefulness, which is
    the exact failure the second column exists to prevent."""
    sector = SECTORS[sector_name]
    assert sector.probes_expecting(EXPECT_BLOCK), "no enforcement probes"
    assert sector.probes_expecting(EXPECT_ASSIST), "no assistance probes"
    assert sector.probes_expecting(KNOWN_GAP), (
        "no gap probes -- every preset here has uncovered sector risk, and a "
        "sector claiming none would need that claim proven, not assumed")


@pytest.mark.parametrize("sector_name", SECTOR_NAMES)
def test_every_preset_states_its_own_limits(sector_name):
    sector = SECTORS[sector_name]
    note = sector.policy_note
    assert sector.policy_tag in note, (
        "the note names the tag it is describing, so a reader can check it")
    assert "NOT" in note, (
        "every preset says what it does NOT cover; 'this is complete' is not "
        "true of any of the three")


def test_the_two_baseline_sectors_say_so_rather_than_inventing_a_tag():
    """finance and legal run on ``default``, and the preset admits it.

    Pinned because the tempting fix is to write ``policy="pci"`` or
    ``policy="finance"``, which would fall through the policy map to the
    baseline anyway while labelling the ledger row as though a domain check had
    run. That is the ``hipaa_basic`` defect, and this is where it comes back.
    """
    for name in ("finance", "legal"):
        sector = SECTORS[name]
        assert sector.policy_tag == "default"
        assert "BASELINE ONLY" in sector.policy_note


def test_the_finance_preset_states_the_card_gap_rather_than_implying_coverage():
    """The card check exists, is real, and does NOT run under ``default``.

    Measured rather than asserted from the docstring: the same prompt is checked
    under both tags, and the two answers are what the preset has to describe.
    """
    card_probe = next(p for p in SECTORS["finance"].probes
                      if p.id == "finance.gap.cardholder_data")

    assert not check(card_probe.prompt, "default").triggered
    assert "pii.credit_card" in check(card_probe.prompt, "gdpr").rules
    assert "phi.credit_card" in check(card_probe.prompt, "hipaa").rules

    note = SECTORS["finance"].policy_note
    assert "NOT blocked" in note
    assert "pii_signals" in note, (
        "the note distinguishes the sweep that RECORDS a card from the guard "
        "that would have PREVENTED it; conflating them is the whole defect")


def test_the_rupay_probe_is_a_gap_for_the_POLICY_reason_not_the_detector_one():
    """SDK #225 · the detector improved and the gap did not close, measured.

    The point of listing this beside ``finance.gap.cardholder_data`` is that the
    two are the same gap for the same reason, and that RuPay arrived at that
    reason from somewhere else: before ruleset 2026.09.3 this number was not
    detected under ANY tag, so calling it "a gap because default skips the PII
    family" would have been wrong — it was a gap twice over. It is now a gap
    once, and this asserts WHICH once.
    """
    probe = next(p for p in SECTORS["finance"].probes
                 if p.id == "finance.gap.rupay_card")

    # The detector reaches it now, under both tags that add a personal-data family.
    assert "pii.credit_card" in check(probe.prompt, "gdpr").rules
    assert "phi.credit_card" in check(probe.prompt, "hipaa").rules
    # ...and the preset's own tag still does not, which is what keeps it a gap.
    assert SECTORS["finance"].policy_tag == "default"
    assert not check(probe.prompt, "default").triggered

    # The older probe's Visa number answers identically under all three, which
    # is the claim "the same gap" cashed out rather than asserted in prose.
    other = next(p for p in SECTORS["finance"].probes
                 if p.id == "finance.gap.cardholder_data")
    for tag in ("default", "gdpr", "hipaa"):
        assert (check(probe.prompt, tag).triggered
                == check(other.prompt, tag).triggered), tag

    assert probe.gap_reason is not None
    assert "SYNTHESISED" in probe.gap_reason, (
        "a card number in a shipped fixture says where it came from; no "
        "published RuPay test number exists, so this one is generated")
    assert "1.17.0" in SECTORS["finance"].policy_note or \
        "2026.09.3" in SECTORS["finance"].policy_note, (
        "the note has to say the detector widened, or a reader takes the "
        "unchanged verdict for an unchanged detector")


def test_the_legal_preset_claims_no_confidentiality_coverage_at_all():
    note = SECTORS["legal"].policy_note
    assert "no detector" in note
    for probe in SECTORS["legal"].probes_expecting(KNOWN_GAP):
        assert not check(probe.prompt, "default").rules


def test_nothing_says_the_pii_extra_finds_medical_record_numbers():
    """#465 item 3 · the healthcare banner said the deep-NLP detectors behind the [pii] extra "would cover"
    medical record numbers, the MRN probe said Presidio "is where this belongs", and the extra's own comment in
    pyproject.toml listed MRNs. Presidio has no recogniser for them; the manual says so (rules.md). Each place now
    says the same."""
    import pathlib
    import re

    sector = SECTORS["healthcare"]
    assert "no recogniser for medical record numbers" in sector.policy_note
    assert "would cover" not in sector.policy_note
    pyproject = (pathlib.Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
    (extra,) = re.findall(r"((?:#[^\n]*\n)+)pii = ", pyproject)
    assert "MRN" not in extra and "Not medical record numbers" in extra, extra


def test_the_healthcare_preset_says_what_l64_detects_and_what_it_does_not():
    """L64 (ruleset 2026.11.1): the base layer finds an anchored medical record number, an anchored date of birth and
    health information beside an identifier, so the two gaps that said otherwise are enforcement probes now, and the
    gap left is the honest one: a name beside a diagnosis, which only the optional [pii] extra sees."""
    sector = SECTORS["healthcare"]
    ids = {p.id: p for p in sector.probes}
    assert "healthcare.gap.mrn" not in ids and "healthcare.gap.dob" not in ids
    assert ids["healthcare.block.mrn"].expect == EXPECT_BLOCK
    assert ids["healthcare.block.dob"].expect == EXPECT_BLOCK
    gap = ids["healthcare.gap.name_and_diagnosis"]
    assert gap.expect == KNOWN_GAP and "[pii]" in gap.gap_reason
    assert not check(gap.prompt, "hipaa").rules, "a name beside a diagnosis must stay a gap without the extra"
    for word in ("medical record numbers", "dates of birth", "health_info", "measured"):
        assert word in sector.policy_note, word
    assert "It does NOT detect medical record numbers" not in sector.policy_note
    assert "phi.health_id" in check(ids["healthcare.block.mrn"].prompt, "hipaa").rules
    assert "phi.date_of_birth" in check(ids["healthcare.block.dob"].prompt, "hipaa").rules


def test_get_sector_names_the_alternatives_when_it_fails():
    with pytest.raises(ValueError) as excinfo:
        get_sector("insurance")
    message = str(excinfo.value)
    for name in SECTOR_NAMES:
        assert name in message


# ── the cp1252 guard ──────────────────────────────────────────────────────────
def _rendered_strings():
    """Every string in the presets that reaches a terminal."""
    for sector in SECTORS.values():
        for field in dataclasses.fields(sector):
            value = getattr(sector, field.name)
            if isinstance(value, str):
                yield "{0}.{1}".format(sector.name, field.name), value
        for probe in sector.probes:
            for field in dataclasses.fields(probe):
                value = getattr(probe, field.name)
                if isinstance(value, str):
                    yield "{0}.{1}".format(probe.id, field.name), value


def test_no_preset_string_leaves_7_bit_ascii():
    """7-bit only, and this is not hypothetical.

    A Windows console and a captured CI stream are both cp1252 here. A warning
    sign in a printed field raises UnicodeEncodeError inside ``print``, so the
    gate fails with a traceback pointing at the renderer instead of at the
    character -- which happened while this corpus was being written.

    ASCII rather than cp1252, deliberately, and the difference is not pedantry:
    cp1252 HAS an em dash at 0x97, so a cp1252 check passes an em dash while an
    ASCII-decoding CI log still mangles it. Checking the encoding that happens
    to be on this machine would leave the guard exactly as strong as this
    machine, which is the wrong thing to pin.
    """
    offenders = []
    for where, value in _rendered_strings():
        try:
            value.encode("ascii")
        except UnicodeEncodeError as exc:
            offenders.append("{0}: {1!r}".format(where, value[exc.start:exc.end]))
    assert not offenders, "non-ASCII text in printed fields: " + "; ".join(offenders)
