"""SDK 1.11.0 / ruleset 2026.08.4 — a card number begins with an assigned issuer.

THE DEFECT
----------
Luhn is a single check digit. Roughly one in ten random 13-19 digit runs passes
it, so the card gate — Luhn plus "not one repeated digit" — reported
``credit_card`` for 2 016 of 20 000 hyphen-delimited build ids. Under ``hipaa``
that fires ``phi.credit_card``, which BLOCKS the prompt in ``mode="block"``.

A card number is not an arbitrary Luhn-passing run. Its leading digits are an
issuer identification number assigned under ISO/IEC 7812, and the assignments
are public. Requiring one is a fact about the payment system, not a heuristic —
which is why :mod:`foxy_audit.issuer_ranges` keeps it as a table.

WHAT THESE TESTS ARE FOR
------------------------
Three separable claims, and each is guarded against a DIFFERENT way of being
wrong:

1. The gate does what it says — real PANs survive, Luhn-passing non-cards do not,
   and the numbers stated in the docs are the numbers the corpora produce. (The
   figures themselves are re-derived by ``test_stated_figures.py``; here the
   PAN set is compared as a SET, because an equal count with a different
   membership is the failure that kept recurring.)
2. Old evidence still replays under the rules that produced it. 2026.08.3 rows
   record ``luhn+distinct`` and must keep meaning Luhn-plus-not-one-repeated-
   digit, INCLUDING its acceptance of what 2026.08.4 now rejects.
3. The fences hold. The phone and digest paths were already right and are not in
   scope, so they are measured every run rather than assumed.
"""

from __future__ import annotations

import json
import random
import re

import pytest

from foxy_audit import hashing, introspect, issuer_ranges, pii, ruleset

from fixtures import identifier_corpora as CORPORA


# ── 1. the gate ──────────────────────────────────────────────────────────────
def _card_digits(text: str):
    return [re.sub(r"\D", "", m.group())
            for m in pii._CARD_CANDIDATE_RE.finditer(text)]


def _fires(text: str) -> bool:
    return any(pii._is_card_number(d) for d in _card_digits(text))


def test_every_real_PAN_in_the_corpus_still_carries_an_assigned_iin():
    """The premise of the whole change, checked rather than assumed.

    If a test card in the obligation set did NOT start with an assigned IIN, the
    gate would drop it and the recall claim below would be measuring a corpus
    that had quietly been made agreeable.
    """
    for pan in CORPORA.REAL_PANS:
        assert issuer_ranges.starts_with_assigned_iin(pan), pan


def test_the_PAN_set_is_IDENTICAL_not_merely_the_same_size():
    """⚠ THE FAILURE THAT KEPT RECURRING WAS AN EQUAL COUNT, DIFFERENT MEMBERS.

    Three consecutive rounds of the card work reported "same recall" from a
    matching total while the set had changed underneath. So this compares sets,
    in BOTH directions, against the gate as it shipped in 1.10.0.
    """
    def shipped_1_10_0(digits):                     # Luhn + not-one-repeated-digit
        return len(set(digits)) > 1 and pii._luhn_ok(digits)

    before = {t for t in CORPORA.PAN_SHAPES
              if any(shipped_1_10_0(d) for d in _card_digits(t))}
    after = {t for t in CORPORA.PAN_SHAPES if _fires(t)}

    assert not (before - after), f"the IIN gate LOST {len(before - after)} PAN shapes"
    assert not (after - before), f"the IIN gate INVENTED {len(after - before)} shapes"
    assert len(after) == 504, len(after)


@pytest.mark.parametrize("digits,why", [
    ("8108420735282737", "MII 8 is healthcare/telecom, not a card issuer"),
    ("7992739871000004", "MII 7 is petroleum"),
    ("1234567812345670", "MII 1 is airlines"),
    ("9876543210987450", "MII 9 is national assignment"),
])
def test_a_luhn_passing_run_from_a_non_card_industry_is_rejected(digits, why):
    """The gate's whole point, one case per non-financial MII.

    Each of these PASSES Luhn and is not one repeated digit, so each was reported
    as ``credit_card`` before this change.
    """
    assert pii._luhn_ok(digits), f"{digits} must pass Luhn or it proves nothing"
    assert len(set(digits)) > 1
    assert not pii._is_card_number(digits), why


@pytest.mark.parametrize("pan", CORPORA.REAL_PANS)
def test_every_issuer_in_the_corpus_survives_the_gate(pan):
    assert pii._is_card_number(pan), f"{pan} is a real test PAN and must survive"


def test_the_zero_heavy_corpus_is_now_completely_clean():
    """0 of 10 057, which is the column the change was aimed at.

    Asserted as a NAMED consequence rather than only as a rate: the survivor the
    IIN table was chosen to exclude is spelled out, so it cannot come back
    quietly under a widened table.
    """
    survivors = [t for t in CORPORA.ZERO_HEAVY if _fires(t)]
    assert survivors == [], survivors
    # The one the `81` decision turned on, named.
    assert not _fires("00000000-0000-0819-8108-420735282737")


def test_the_LIVE_gate_still_rejects_the_named_survivor_and_by_the_UUID_RULE():
    """⚠ THE TEST ABOVE DOES NOT COVER THE CURRENT DETECTOR, AND A FALSIFICATION
    RUN PROVED IT. ``_fires`` there calls ``pii._is_card_number`` — the
    2026.08.4 gate — which is right for a test about what 2026.08.4 fixed, and
    means the named survivor was pinned only against a gate nobody ships. With
    the UUID rule deleted from the live path, that file stayed green and only a
    column total in ``test_stated_figures`` moved. A survivor named in three
    docstrings deserves a named assertion against the rules that actually run.

    And it asserts WHICH rule rejects it, not merely that something does. Under
    2026.09.3 the digits ``8108420735282737`` are a valid RuPay PAN by every
    other test — prefix, length and checksum — so if the UUID rule goes, this
    string becomes a card. Checking only "no card" would also pass if `81` were
    dropped from the table, which is a different bug with the same symptom.
    """
    survivor = "00000000-0000-0819-8108-420735282737"

    found = list(pii._CARD_CANDIDATE_RE.finditer(survivor))
    assert found, "the candidate regex no longer reaches inside the UUID"
    assert not any(pii._accepts_card(m) for m in found), (
        "the live gate accepts a candidate inside a UUID")

    # ...and every OTHER half of the gate says yes, which is why the UUID rule
    # is load-bearing rather than tidying.
    tail = "8108420735282737"
    assert pii._luhn_ok(tail)
    assert len(set(tail)) > 1
    assert issuer_ranges.issuer_for(tail) == "rupay"
    assert issuer_ranges.length_allowed(tail)
    assert pii._is_card_number_2(tail), (
        "the digits alone ARE a card under 2026.09.3; if this flips, the test "
        "above stops testing the UUID rule and starts testing the table")

    # The same digits in a context that is NOT a UUID are a card, so the rule
    # rejects the shape and not the number.
    plain = "ref " + tail + " on file"
    assert any(pii._accepts_card(m)
               for m in pii._CARD_CANDIDATE_RE.finditer(plain))


def test_the_issuer_table_reads_like_a_table():
    """The brief's actual requirement: a fact anyone can check, not a regex.

    Guards the SHAPE, because the value of this table is that a reader can put
    it beside an issuer's published ranges. A flat blob of prefixes with no
    network names is the same behaviour and a worse artefact.
    """
    assert set(issuer_ranges.ASSIGNED_IINS) == {
        "visa", "mastercard", "amex", "discover",
        "diners", "jcb", "unionpay", "maestro"}
    for network, prefixes in issuer_ranges.ASSIGNED_IINS.items():
        assert prefixes, network
        assert all(p.isdigit() for p in prefixes), network
    # The 2-series is the one a hand-written table forgets: Mastercard has issued
    # from 2221-2720 since 2017, and a card in that range is not exotic.
    assert "2221" in issuer_ranges.ASSIGNED_IINS["mastercard"]
    assert "2720" in issuer_ranges.ASSIGNED_IINS["mastercard"]
    assert pii._is_card_number("2223003122003222"), "a real 2-series Mastercard"


def test_81_is_absent_from_the_2026_08_4_table_and_present_in_ISSUERS_2():
    """⚠ A DELIBERATE EXCLUSION MUST NOT LOOK LIKE AN OVERSIGHT — AND THE REASON
    RECORDED FOR IT MUST BE THE TRUE ONE. BOTH HALVES NOW.

    2026.09.3 admits RuPay through :data:`issuer_ranges.ISSUERS_2`, and that
    does NOT release the old table: ``ASSIGNED_IINS`` is the data behind four
    published validator names, so 81 has to stay out of it forever and the
    docstring's account of WHY it was excluded has to stay the true one. A
    version that fixed the gap by editing the old table would have re-dated
    every 2026.08.4 row's meaning.

    The first version of this guard enforced a WRONG reason. It asserted the
    docstring named UnionPay and 62, because the docstring claimed 81 was a
    UnionPay mislabel and reasoned from the major industry identifier. 81 is
    RuPay, India's domestic network: a real assigned range. So excluding it is
    not the removal of a bogus listing, it is a deliberate FALSE NEGATIVE ON REAL
    CARDS — and a guard that locks in the comfortable version of the reason is
    worse than no guard, because it certifies it.

    What is required now is the accurate account: the network named, the fact
    that the range is real, and the measurement the trade rests on.
    """
    assert not any(p.startswith("81")
                   for prefixes in issuer_ranges.ASSIGNED_IINS.values()
                   for p in prefixes)
    # ...and the other half: the new table carries all six ranges.
    assert issuer_ranges.ISSUERS_2["rupay"].prefixes == (
        "60", "6521", "6522", "81", "82", "508")
    assert issuer_ranges.ISSUERS_2["rupay"].lengths == (16,), (
        "RuPay issues at 16 digits only — that is what makes the 13-15 digit "
        "build ids sharing its prefixes fail by LENGTH instead of being "
        "admitted by prefix")

    doc = issuer_ranges.__doc__
    assert "RuPay" in doc, "name the network whose cards are missed"
    assert "81" in doc
    # RuPay's other ranges, so the gap is stated in full rather than as one case.
    for other in ("60", "6521", "6522", "82", "508"):
        assert other in doc, other
    # And the two halves of an honest trade: what it costs, and that the corpus
    # containing no RuPay card is why it looks free.
    assert "false negative" in doc.lower()
    # ⚠ POSITIVE, NOT A BLOCKLIST. The first cut asserted the word "mislabel"
    # was absent — and went red on THIS module, whose paragraph uses that word to
    # disavow it. Forbidding the vocabulary of an honest correction is the same
    # mistake as forbidding a module from recounting its own near miss. What is
    # required instead is the substance a wrong version cannot carry: that the
    # range is REAL and ASSIGNED, which is the whole reason excluding it costs
    # something.
    assert "real" in doc.lower() and "assigned" in doc.lower()
    assert "deliberate" in doc.lower(), "an exclusion must not read as an oversight"
    assert "no rupay card" in doc.lower(), (
        "say that the corpus contained no RuPay card, which is why the trade "
        "looked free")
    # ⚠ AND THE NEW ACCOUNT, BESIDE THE OLD ONE. The 2026.08.4 reasoning is
    # history and has to stay legible as history; what 2026.09.3 does instead
    # has to be here too, or a reader of this module learns only the half that
    # is no longer true.
    assert "2026.09.3" in doc, "say what the new version does about RuPay"
    assert "length" in doc.lower(), "name the rule that reversed the trade"
    assert "681" in doc, (
        "state what a bare prefix flip would have cost — it is the measurement "
        "the old paragraph predicted and this one has to answer")


def test_the_new_table_reads_like_a_table_and_cites_its_sources():
    """The same requirement as the old table, plus the two things it adds.

    A length that nobody can check is worse than no length: it rejects real
    cards and nothing in the file says where the number came from. So every row
    names its source and its date, and the sources say whether they are primary
    or secondary — this batch could not machine-read a single primary one, and
    a row that hid that would be a guess wearing a citation.
    """
    table = issuer_ranges.ISSUERS_2
    assert set(table) == {"visa", "mastercard", "amex", "discover", "diners",
                          "jcb", "unionpay", "maestro", "rupay"}
    for network, issuer in table.items():
        assert issuer.prefixes, network
        assert all(p.isdigit() for p in issuer.prefixes), network
        assert issuer.lengths, network
        assert all(12 <= n <= 19 for n in issuer.lengths), (network, issuer.lengths)
        assert issuer.lengths == tuple(sorted(set(issuer.lengths))), network
        assert issuer.source.strip(), network
        assert "2026-" in issuer.source, f"{network}: no date read"
        assert ("SECONDARY" in issuer.source or "PRIMARY" in issuer.source), (
            f"{network}: a source has to say whether it is primary")
    # The 2-series is still the row a hand-written table forgets.
    assert "2221" in table["mastercard"].prefixes
    assert "2720" in table["mastercard"].prefixes
    # The old table's rows are unchanged in the new one, prefix for prefix, so
    # the only DIFFERENCE is RuPay plus the lengths.
    for network, prefixes in issuer_ranges.ASSIGNED_IINS.items():
        assert table[network].prefixes == prefixes, network
    assert set(table) - set(issuer_ranges.ASSIGNED_IINS) == {"rupay"}


#: The networks as ``docs/sdk/rules.md`` spells them, mapped to their keys in
#: ISSUERS_2. Written out so a row RENAMED in the docs fails loudly instead of
#: being skipped as "a row we do not recognise".
_DOC_NETWORK_NAMES = {
    "Visa": "visa", "Mastercard": "mastercard", "Amex": "amex",
    "Discover": "discover", "Diners": "diners", "JCB": "jcb",
    "UnionPay": "unionpay", "Maestro": "maestro", "RuPay": "rupay",
}


def _expand_doc_cell(cell: str) -> tuple:
    """``51 to 55, 2221 to 2720`` / ``13, 16, 19`` / ``16 to 19`` -> the values it names.

    The docs write a range in words (the owner's no-dash rule, 2026-10-05), and
    nothing writes one with a dash any more, so a dash is not read as a range:
    one written back stays a single unexpanded value and fails the comparison.
    A range is INCLUSIVE at both ends and both ends have the same width, which
    is what makes ``2221 to 2720`` an expansion into 4-character prefixes rather
    than into integers.
    """
    values = []
    for token in cell.replace("**", "").replace("`", "").split(","):
        token = token.strip()
        if not token:
            continue
        if " to " in token:
            low, high = (part.strip() for part in token.split(" to ", 1))
            assert len(low) == len(high), ("ragged range in the docs", token)
            values.extend(str(n).zfill(len(low)) for n in range(int(low), int(high) + 1))
        else:
            values.append(token)
    return tuple(values)


def _doc_issuer_rows() -> dict:
    """The nine-row issuer table out of ``docs/sdk/rules.md``, parsed."""
    from pathlib import Path

    rules = (Path(__file__).resolve().parents[2]
             / "docs" / "sdk" / "rules.md").read_text(encoding="utf-8")
    block = rules.split("| Network | Prefixes | Lengths issued at |", 1)
    assert len(block) == 2, (
        "the issuer table's header is gone from rules.md, or was reworded -- "
        "this test cannot silently find nothing and pass")
    rows = {}
    for line in block[1].splitlines():
        line = line.strip()
        if not line.startswith("|"):
            if rows:
                break          # the table ended
            continue
        cells = [c.strip() for c in line.strip("|").split("|")]
        if len(cells) != 3 or set(cells[0]) <= set("-: "):
            continue
        name = cells[0].replace("**", "").strip()
        rows[name] = (cells[1], cells[2])
    return rows


def test_the_issuer_table_IN_THE_DOCS_is_the_table_in_the_code():
    """⚠ THE FIGURE SCANNER CANNOT SEE THIS TABLE, AND IT IS THE PART CUSTOMERS
    READ.

    ``test_stated_figures`` matches ``N of M`` / ``N/M`` / ``N -> M``. The
    lengths column is ``16 to 19`` and ``13, 16, 19``, which is none of those, so
    every cell in the nine-row table in ``docs/sdk/rules.md`` was invisible to
    the guard: a length could be corrected in ``ISSUERS_2`` and the shipped
    documentation would keep telling customers the old one, green all the way
    through. A doc that is wrong about which cards are detected is worse than a
    doc that is missing, because it is relied on.

    So the table is compared to the code CELL BY CELL, both columns, both
    directions -- no row in the docs the code does not have, and no row in the
    code the docs do not list. Ranges are expanded, so ``644 to 649`` is checked
    as the six prefixes it claims and not as a string that happens to match.
    """
    doc_rows = _doc_issuer_rows()
    assert set(doc_rows) == set(_DOC_NETWORK_NAMES), (
        "the docs list a different set of networks than this test knows",
        sorted(doc_rows), sorted(_DOC_NETWORK_NAMES))
    assert set(_DOC_NETWORK_NAMES.values()) == set(issuer_ranges.ISSUERS_2), (
        "a network was added to or removed from ISSUERS_2 and the docs table "
        "was not touched",
        sorted(_DOC_NETWORK_NAMES.values()), sorted(issuer_ranges.ISSUERS_2))

    for doc_name, key in sorted(_DOC_NETWORK_NAMES.items()):
        prefix_cell, length_cell = doc_rows[doc_name]
        issuer = issuer_ranges.ISSUERS_2[key]
        assert _expand_doc_cell(prefix_cell) == issuer.prefixes, (
            doc_name, "prefixes", prefix_cell)
        assert tuple(int(n) for n in _expand_doc_cell(length_cell)) == issuer.lengths, (
            doc_name, "lengths", length_cell, issuer.lengths)


def test_the_doc_table_parser_would_notice_a_wrong_cell():
    """CONTROL. A comparison is only worth having if it can fail, and a parser
    that quietly returns nothing for an unrecognised cell would pass the test
    above over an empty table forever -- which is the failure mode this repo
    keeps finding.
    """
    assert _expand_doc_cell("`644` to `649`") == ("644", "645", "646", "647",
                                                    "648", "649")
    assert _expand_doc_cell("13, 16, 19") == ("13", "16", "19")
    assert _expand_doc_cell("**`60`**, `81`") == ("60", "81")
    # ...and the mutation the real test has to catch.
    assert _expand_doc_cell("16 to 19") != _expand_doc_cell("16, 19")
    # A dash is no range: written back into the table it stays one value, and
    # the comparison above fails on it.
    assert _expand_doc_cell("16\u201319") == ("16\u201319",)


def test_the_longest_prefix_names_the_issuer_and_the_UNION_decides_the_card():
    """⚠ THIS TEST ASSERTED THE DEFECT, IN SO MANY WORDS, AND PASSED.

    It read: "Discover would accept 17 digits; RuPay does not, and RuPay is the
    more specific prefix — if this passes, precedence has been lost". That is a
    confident statement of a rule nobody should want. ``65210000000000009`` is
    17 digits, Luhn-valid, and was detected as a card by every ruleset from
    2026.08.4 through 2026.09.2; "precedence" made a release that exists to
    DETECT MORE cards silently detect one fewer. The #225 merge gate found it by
    replaying the corpora under the older rulesets, which is the check this test
    was standing in for and not doing.

    A test written from the implementation inherits the implementation's
    mistakes and then certifies them. The claim is split now, because there are
    two claims and only one of them was ever about precedence:

    * ``issuer_for`` NAMES a network, longest prefix first. A label.
    * ``length_allowed`` decides, and it asks the UNION: does ANY network
      issuing from a matching prefix issue at this length? ``65`` and ``6521``
      do not "disagree" — they are two overlapping issuing ranges, and a
      17-digit run beginning ``6521`` is a plausible Discover card.

    The direction that pays for RuPay is asserted beside it, because a fix that
    only widened would bring the entire build-id column back.
    """
    # The label: longest prefix first.
    assert issuer_ranges.issuer_for("6521833844167297") == "rupay"
    assert issuer_ranges.issuer_for("6500000000000000") == "discover"
    assert issuer_ranges.issuer_for("6011111111111117") == "discover"
    assert issuer_ranges.issuer_for("8118840520529943") == "rupay"
    assert issuer_ranges.issuer_for("9999999999999999") is None
    assert issuer_ranges.issuers_matching("6521833844167297") == ("rupay", "discover")
    assert issuer_ranges.issuers_matching("8118840520529943") == ("rupay",)

    # The verdict: the union, at every length Discover issues at.
    for extra in range(0, 4):
        run = "6521833844167297" + "0" * extra
        assert issuer_ranges.length_allowed(run), (
            "a %d-digit 6521 run is a Discover card and 2026.09.2 detected it; "
            "reading only RuPay's lengths is how it went missing" % len(run))
    # ...and NOT at a length neither network issues at.
    for short in range(13, 16):
        assert not issuer_ranges.length_allowed("6521" + "0" * (short - 4)), short

    # The other direction, unchanged: `81` is RuPay's alone, at 16 only, which
    # is what keeps 13-15 digit build ids out.
    assert issuer_ranges.length_allowed("8118840520529943")
    for short in range(13, 16):
        assert not issuer_ranges.length_allowed("81" + "0" * (short - 2)), short

    # An unknown prefix has no lengths, and must not be admitted by default.
    assert not issuer_ranges.length_allowed("9999999999999999")


def test_the_OLDER_rulesets_still_detect_every_card_they_used_to():
    """The check that would have caught the narrowing, now run on every version.

    ⚠ A WIDENING RELEASE MUST NOT LOSE A DETECTION. Not "should not" — the
    whole argument for shipping a new validator name rather than editing a
    table is that old rows keep their meaning, and the mirror of that promise is
    that new rows do not quietly mean LESS. So: every card shape the shipped
    2026.09.2 gate detected is still detected by the live one, asserted as a set
    difference rather than a count, over every corpus that carries real PANs.

    This is the assertion whose absence let ``6521`` at 17-19 digits disappear
    behind a green suite.
    """
    from foxy_audit import ruleset

    previous = ruleset.load("2026.09.2")
    live = ruleset.load(ruleset.CURRENT_VERSION)

    def detected(definition, texts):
        return {t for t in texts
                if any(m.rule_id == "phi.credit_card"
                       for m in introspect.replay(definition, t, "hipaa"))}

    population = list(CORPORA.PAN_SHAPES) + list(CORPORA.PAN_SHAPES_2) + [
        "card %s here" % digits for _name, digits in CORPORA.RIGHT_LENGTH_RUNS]
    lost = detected(previous, population) - detected(live, population)
    assert not lost, (
        "%d card shape(s) that 2026.09.2 detected are NOT detected by %s"
        % (len(lost), ruleset.CURRENT_VERSION), sorted(lost)[:5])


def test_the_new_digest_covers_the_lengths_and_ignores_the_grouping():
    """The asymmetry :data:`TABLE_DIGEST` already has, one step further.

    A regrouping changes no verdict, so it must not move the digest; a LENGTH
    changes verdicts, so it must. Both directions, because a digest over the
    whole structure would mint a ruleset for an inert edit and a digest over
    prefixes alone would let the lengths move under a sealed ruleset — which is
    SDK #220's defect exactly.
    """
    import hashlib
    import json

    def digest_of(table):
        return hashlib.sha256(json.dumps(
            sorted(([prefix, list(issuer.lengths)]
                    for issuer in table.values() for prefix in issuer.prefixes)),
            sort_keys=True, separators=(",", ":"),
            ensure_ascii=True).encode("utf-8")).hexdigest()

    table = issuer_ranges.ISSUERS_2
    assert digest_of(table) == issuer_ranges.TABLE_DIGEST_2

    # Inert: move a prefix between two networks that issue at the SAME lengths,
    # so every [prefix, lengths] pair is unchanged and no verdict can move.
    # ⚠ IT HAS TO BE SUCH A PAIR. The first cut of this moved `37` from amex to
    # diners and handed diners amex's lengths — which silently re-lengthed
    # every OTHER diners prefix, moved the digest, and would have "proved" that
    # a regrouping is not inert. unionpay and jcb both issue at 16-19.
    Issuer = issuer_ranges.Issuer
    assert table["unionpay"].lengths == table["jcb"].lengths
    regrouped = dict(table)
    regrouped["unionpay"] = Issuer((), table["unionpay"].lengths,
                                   table["unionpay"].source)
    regrouped["jcb"] = Issuer(table["jcb"].prefixes + table["unionpay"].prefixes,
                              table["jcb"].lengths, table["jcb"].source)
    assert digest_of(regrouped) == issuer_ranges.TABLE_DIGEST_2, (
        "regrouping a prefix under a network with the same lengths changed no "
        "verdict and must not mint a version")

    # Not inert: one length.
    moved = dict(table)
    moved["rupay"] = Issuer(table["rupay"].prefixes, (15, 16), table["rupay"].source)
    assert digest_of(moved) != issuer_ranges.TABLE_DIGEST_2

    # Not inert: one prefix.
    dropped = dict(table)
    dropped["rupay"] = Issuer(("60", "6522", "81", "82", "508"),
                              table["rupay"].lengths, table["rupay"].source)
    assert digest_of(dropped) != issuer_ranges.TABLE_DIGEST_2


def test_the_old_table_and_its_digest_are_untouched():
    """⚠ THE LINE THIS WHOLE BATCH IS NOT ALLOWED TO CROSS. Four published
    validator names bind to ``ASSIGNED_IINS``; rows in customers' chains name
    them. The literal is asserted in ``test_ruleset.py`` too — here beside the
    new table, where someone editing one would be standing.
    """
    assert issuer_ranges.TABLE_DIGEST == (
        "da701750bb3d6ae78700831ca37fe4ef70c9c1fbf103f91ab3f22c549ce2ab8b")
    assert set(issuer_ranges.ASSIGNED_IINS) == {
        "visa", "mastercard", "amex", "discover",
        "diners", "jcb", "unionpay", "maestro"}
    assert issuer_ranges.TABLE_DIGEST != issuer_ranges.TABLE_DIGEST_2


def test_the_synthesised_RuPay_PANs_are_what_the_fixture_says_they_are():
    """They are not real cards and the corpus must not imply they are.

    Six prefixes, 16 digits, Luhn-valid, seeded — and NOT drawn from any BIN
    list or generator. The generator is in the fixture; this re-runs it.
    """
    pans = CORPORA.RUPAY_PANS
    assert len(pans) == 6
    prefixes = ("60", "6521", "6522", "81", "82", "508")
    for pan, prefix in zip(pans, prefixes):
        assert pan.startswith(prefix), (pan, prefix)
        assert len(pan) == 16
        assert pii._luhn_ok(pan), pan
        assert issuer_ranges.issuer_for(pan) == "rupay", pan
    assert len(set(pans)) == 6
    # Reproducible: the fixture's own generator, run again, gives these.
    assert CORPORA._synthesised_rupay() == pans
    # And they are NOT in the six-PAN corpus, which the historical rows read.
    assert not set(pans) & set(CORPORA.REAL_PANS)
    assert CORPORA.REAL_PANS_2 == CORPORA.REAL_PANS + pans


def test_the_RuPay_ranges_the_table_DOES_accept_are_stated_correctly():
    """The docstring's factual claim, executed rather than believed.

    It says 6521 and 6522 are already accepted, via Discover's ``65``, and that
    the other four are not. Both halves are checked here, because a sentence
    about which cards get through is exactly the kind that rots silently.
    """
    accepted = {"6521", "6522"}
    missed = {"60", "81", "82", "508"}
    for prefix in accepted | missed:
        padded = prefix + "0" * (16 - len(prefix))
        got = issuer_ranges.starts_with_assigned_iin(padded)
        assert got is (prefix in accepted), f"RuPay {prefix}: accepted={got}"


# ── 2. old evidence replays under its own rules ──────────────────────────────
KEY = "foxy_sk_s10_test"
EVENT = "22222222-2222-4222-8222-222222222222"
#: Luhn-passing, 8 distinct digits, and NOT an assigned issuer UNDER THE
#: 2026.08.4 TABLE — so 2026.08.3 called it a card and 2026.08.4 does not. That
#: disagreement is the whole test.
#:
#: ⚠ ITS NAME IS NOW HALF FALSE AND IS KEPT ANYWAY. From 2026.09.3 these digits
#: ARE an assigned issuer: `81` is RuPay, at 16 digits. Renaming the constant
#: would erase the reason the 2026.08.3/2026.08.4 pair exists, so it keeps the
#: name it was given and this note says what changed underneath it.
NON_ISSUER = "8108420735282737"
PROMPT = f"ref {NON_ISSUER} on file"


def _export(tmp_path, version):
    row = {"seq": 1, "event_id": EVENT, "commitment_alg": "hmac-sha256",
           "policy_tag": "hipaa",
           "prompt_hash": hashing.commitment_hex(PROMPT, KEY),
           "event_metadata": {"policy_rules": ["phi.credit_card"],
                              "ruleset_version": version,
                              "ruleset_hash": ruleset.hash_of(ruleset.load(version))}}
    path = tmp_path / "logs.json"
    path.write_text(json.dumps({"logs": [row]}), encoding="utf-8")
    return str(path)


def test_a_2026_08_3_row_still_replays_as_a_card(tmp_path):
    """⚠ OLD EVIDENCE STAYS INTERPRETABLE UNDER THE RULES THAT PRODUCED IT.

    This row was minted when ``luhn+distinct`` was the card validator, and under
    that name this run WAS a card. Replaying it under today's stricter gate would
    make the row look like a lie about itself — the exact failure the frozen
    registry exists to prevent, arriving through the validator instead of the
    pattern.
    """
    result = introspect.explain(PROMPT, EVENT, _export(tmp_path, "2026.08.3"), KEY)

    assert result.status == "explained", result.message
    assert result.ruleset_verified is True
    assert [m.rule_id for m in result.matches] == ["phi.credit_card"], result.message

    # ⚠ AND THE LIVE SDK NOW AGREES WITH THE OLD ROW, FOR A DIFFERENT REASON —
    # WHICH IS THE POINT OF #225 AND IS WORTH READING SLOWLY.
    #
    # Until 2026.09.3 this line asserted the opposite: today's gate said NO
    # card, the 2026.08.3 row said card, and the disagreement was the whole
    # demonstration. `8108420735282737` was chosen precisely because it was
    # Luhn-valid with eight distinct digits and NOT an assigned issuer.
    #
    # It is an assigned issuer now. `81` is RuPay, the exclusion was always a
    # deliberate false negative on real cards (see `issuer_ranges`), and
    # 2026.09.3 admits it at 16 digits. So the live answer moved to "card" —
    # not because the old gate was wrong about what it knew, but because the
    # table learned something. The versioning claim is unaffected and is now
    # carried by `test_the_same_row_under_2026_08_4_reports_no_card` and by
    # `test_each_published_validator_name_keeps_its_own_meaning`: the frozen
    # 2026.08.4 definition still answers NO for this text, forever.
    assert "credit_card" in pii.detect_pii(PROMPT, ""), (
        "8108420735282737 is RuPay's 81 at 16 digits, Luhn-valid — from "
        "2026.09.3 the live detector reports it")
    assert issuer_ranges.issuer_for(NON_ISSUER) == "rupay"
    # ...and the 2026.08.4 gate, whose name a row can still record, does not.
    assert not pii._is_card_number(NON_ISSUER)


def test_the_same_row_under_2026_08_4_reports_no_card(tmp_path):
    """The other half: today's ruleset applied to today's evidence.

    Without this the test above would pass just as well if replay ignored the
    validator entirely.
    """
    result = introspect.explain(PROMPT, EVENT, _export(tmp_path, "2026.08.4"), KEY)
    assert result.status == "no_matches", result.message
    assert result.matches == []


def test_each_published_validator_name_keeps_its_own_meaning():
    """The registry's promise, asserted name by name against one input.

    ``luhn`` accepts a repeated-digit run; ``luhn+distinct`` does not but accepts
    a non-issuer run; ``luhn+iin+distinct`` accepts neither. Three names, three
    meanings, none of them redefining another.
    """
    v = introspect._VALIDATORS
    assert v["luhn"]("0000000000000000") is True
    assert v["luhn+distinct"]("0000000000000000") is False
    assert v["luhn+distinct"](NON_ISSUER) is True
    assert v["luhn+iin+distinct"](NON_ISSUER) is False
    assert v["luhn+iin+distinct"]("4111111111111111") is True


def test_the_new_version_is_registered_and_the_old_ones_are_untouched():
    """A mint adds; it never edits. The three prior digests are literals.

    ⚠ THIS FILE IS 1.11.0's, AND ITS SUBJECT IS 2026.08.4 — NOT "whatever is
    current". It asserted ``CURRENT_VERSION == "2026.08.4"``, and 1.13.0's mint
    moved that pointer for a reason unrelated to the card gate, so the guard
    failed on a change it has no opinion about. Rewritten to say what it always
    meant: 2026.08.4 is REGISTERED and still carries the gate this file is about.

    Tracking the current version is one guard's job, not every guard's —
    ``test_ruleset.py::test_the_shipped_rows_carry_the_CURRENT_published_digest``
    does it, and does it against the wire rather than against a literal.
    """
    assert "2026.08.4" in ruleset.known_versions()
    assert ruleset.drift() is None
    for version, digest in (
            ("2026.08.1", "2995b7fcc2ac83a09336fdd5047fec893c5ffe3cdd01fbc2c61cb3e7a2ab1ed0"),
            ("2026.08.2", "59888ec66b3e2b84f550412ec5f2372e9d90f4a8df66a9e5ad9193f7c17b1f62"),
            ("2026.08.3", "100daf439ccbe706e607c9be2b079ae9a2b96f2f099c0b4b5900491cc7a18753")):
        assert ruleset.hash_of(ruleset.load(version)) == digest, version
    assert ruleset.load("2026.08.3")["pii_detectors"]["credit_card"]["validator"] \
        == "luhn+distinct"
    assert ruleset.load("2026.08.4")["pii_detectors"]["credit_card"]["validator"] \
        == "luhn+iin+distinct"
    # The PATTERN did not move — only the validator name.
    assert (ruleset.load("2026.08.3")["pii_detectors"]["credit_card"]["pattern"]
            == ruleset.load("2026.08.4")["pii_detectors"]["credit_card"]["pattern"])


# ── 3. the fences ────────────────────────────────────────────────────────────
def test_the_UUID_RULE_IS_LINEAR_in_the_length_of_the_prompt():
    """⚠ THIS RULE RUNS SYNCHRONOUSLY BEFORE THE CUSTOMER'S MODEL CALL, AND ITS
    FIRST VERSION WAS QUADRATIC.

    ``_inside_a_uuid`` rescanned the whole prompt for every card candidate, so
    the pre-flight guard went from 0.14 s to 21 s on a 249 KB prompt of build
    ids and UUIDs — not a failure, not an exception, just the guard quietly
    becoming the slowest thing in the caller's request. Nothing in the suite
    could see it: every functional assertion passed, because the ANSWERS were
    right.

    The bound is deliberately loose — a ratio, on one machine, with a tolerance
    no ordinary variation reaches. It is not a benchmark and must never become
    one: a tight timing assertion on a laptop is a flake, and a flake gets
    deleted, and then nothing is watching. What it catches is the shape —
    quadratic growth is a factor of ~16 across a 4x size step, and the bound is
    4x that step.
    """
    import time

    def corpus(count: int) -> str:
        rng = random.Random(225)
        parts = []
        for index in range(count):
            if index % 3:
                parts.append("build-%d-rc1" % rng.randrange(10 ** 15))
            else:
                parts.append("%08x-%04x-%04x-%04x-%012x" % (
                    rng.getrandbits(32), rng.getrandbits(16), rng.getrandbits(16),
                    rng.getrandbits(16), rng.getrandbits(48)))
        return " ".join(parts)

    def elapsed(text: str) -> float:
        start = time.perf_counter()
        pii._has_card(text)
        pii.redact(text)
        return time.perf_counter() - start

    small, large = corpus(500), corpus(4000)
    assert len(large) > 7.5 * len(small), (len(small), len(large))

    # Warm the regex caches so the first call does not pay for both.
    elapsed(small)
    small_cost = min(elapsed(small) for _ in range(3))
    large_cost = min(elapsed(large) for _ in range(3))

    # ⚠ THE SIZES AND THE BOUND ARE MEASURED, NOT PICKED. A first cut used a 4x
    # step and a 16x bound on the reasoning that linear is 4 and quadratic is
    # 16 — and the reverted implementation PASSED it, at ratio 10.9, because
    # fixed per-call overhead dilutes the quadratic term at small sizes. A
    # threshold argued from the exponent rather than measured against the real
    # regression is a guard that agrees with the bug.
    #
    # Measured on this machine, same texts, both implementations:
    #   500 -> 2000 parts:  quadratic 10.9x   linear 3.2x   (bound of 16 MISSES)
    #   500 -> 4000 parts:  quadratic 43.5x   linear 6.4x
    # So: an 8x step and a bound of 16, which sits 2.5x above the linear ratio
    # and 2.7x below the quadratic one — slack on both sides, and it bites.
    assert large_cost <= 16 * max(small_cost, 1e-4), (
        "the card path grew faster than the prompt: %.4fs -> %.4fs for an 8x "
        "text. The UUID rule is scanning per candidate again."
        % (small_cost, large_cost))


def test_the_uuid_spans_are_computed_once_per_text_not_once_per_candidate():
    """The same claim as a COUNT rather than a clock, because a timing test is
    evidence about a machine and this is evidence about the code.

    Counting the scans is what actually pins the fix; the timing test above is
    what makes the consequence legible. Either alone is weaker: a counter can be
    satisfied by caching that still costs, and a clock can be satisfied by a
    fast machine.
    """
    text = " ".join(["build-%016d-rc1" % n for n in range(300)]
                    + ["00000000-0000-0819-8108-420735282737"] * 20)
    calls = []
    original = pii._uuid_spans

    def counting(value):
        calls.append(value)
        return original(value)

    pii._uuid_spans = counting
    try:
        pii._has_card(text)
        detect_calls = len(calls)
        calls.clear()
        pii.redact(text)
        redact_calls = len(calls)
    finally:
        pii._uuid_spans = original

    assert detect_calls == 1, ("detection rescanned the text", detect_calls)
    assert redact_calls == 1, ("redaction rescanned the text", redact_calls)


def test_the_phone_path_did_not_move():
    """OUT OF SCOPE AND MEASURED ANYWAY. 168/168, and 0.000% on both digest
    populations — re-measured every run rather than trusted to a comment."""
    detected = {t for t in CORPORA.PHONE_SHAPES if "phone" in pii.detect_pii(t, "")}
    assert len(detected) == len(CORPORA.PHONE_SHAPES) == 168

    for corpus in (CORPORA.SHA256_DIGESTS, CORPORA.RANDOM_UUIDS):
        assert not [t for t in corpus if "phone" in pii.detect_pii(t, "")]


def test_the_card_change_did_not_touch_any_other_detector():
    """The blast radius, asserted. Only ``credit_card`` may differ from 1.10.0."""
    for text in ("email a@b.co", "ssn 123-45-6789", "ip 10.0.0.1",
                 "call 415-555-0134 now"):
        labels = pii.detect_pii(text, "gdpr")
        assert "credit_card" not in labels, text
        assert labels, f"{text} must still be detected as something"


# ── 4. the honesty line ──────────────────────────────────────────────────────
#: The three surfaces the claim has to appear on. A number that improves is easy
#: to state; the limit that comes with it is what gets quietly dropped in the
#: next edit, so its presence is a test rather than an intention.
_HONESTY_SURFACES = {
    "the detector itself": "sdk/src/foxy_audit/pii.py",
    "the changelog": "sdk/src/foxy_audit/__init__.py",
    "the PyPI long description": "sdk/README.md",
    "the frozen module": "sdk/src/foxy_audit/rulesets/v2026_08_4.py",
}


@pytest.mark.parametrize("where,rel", sorted(_HONESTY_SURFACES.items()))
def test_the_corpus_limit_is_stated_wherever_the_improvement_is(where, rel, ):
    """⚠ "NO RECALL COST" IS A CORPUS RESULT, NOT A PROPERTY OF THE GATE.

    PAN_SHAPES is built from mainstream test cards, which carry valid IINs BY
    CONSTRUCTION — so the corpus is structurally incapable of showing the one
    thing this change could break: a regional or private-label issuer outside the
    table, which would now be MISSED.

    Every surface that states the improvement must state that limit beside it.
    Measured rather than trusted, because deleting the caveat is a one-line edit
    that leaves every other test in this file green — which is exactly what the
    mutation sweep found when this guard did not exist.
    """
    from pathlib import Path

    repo = Path(__file__).resolve().parents[2]
    if not (repo / "sdk" / "README.md").is_file():
        pytest.skip("cross-checks repository documentation, absent from the sdist")

    text = (repo / rel).read_text(encoding="utf-8")
    # The four parts of the claim, each in whatever words the surface uses.
    assert "by construction" in text.lower(), f"{where}: why the corpus cannot see it"
    assert "#219" in text or "219" in text, f"{where}: the standing reminder"
    # ⚠ AND THE NAMED EXAMPLE. "a regional issuer might be missed" is an
    # abstraction a reader skims; "a RuPay card on 60, 81, 82 or 508 is not
    # detected" is a fact they can act on. Deleting the name from any one
    # surface was silent until this line — measured in the mutation sweep.
    assert "rupay" in text.lower(), (
        f"{where}: name the network whose cards this actually misses")
    assert any(word in text.lower() for word in ("regional", "private-label")),         f"{where}: what would actually be missed"


def test_the_claim_the_honesty_line_qualifies_is_the_one_being_made():
    """CONTROL. The caveat is only worth guarding beside the claim it limits.

    If the improvement figure ever stops being stated, this file would be
    enforcing a disclaimer for a number nobody publishes — so the number is
    asserted here too, from the corpora, not from the prose.
    """
    from pathlib import Path

    repo = Path(__file__).resolve().parents[2]
    if not (repo / "sdk" / "README.md").is_file():
        pytest.skip("cross-checks repository documentation, absent from the sdist")

    hits = sum(1 for t in CORPORA.HYPHENATED_IDS if _fires(t))
    assert hits == 621, hits
    readme = (repo / "sdk" / "README.md").read_text(encoding="utf-8")
    assert "621" in readme, "the figure the caveat qualifies is not stated"


def test_the_detector_itself_carries_the_caveat_not_just_the_file():
    """A FILE-LEVEL CHECK IS TOO COARSE FOR "the detector's own comment".

    pii.py states the limit TWICE - beside the variant table, and inside
    ``_is_card_number``. The parametrised guard above reads the whole file, so
    deleting EITHER one left it green: measured, by removing the function's
    paragraph and watching the mutation sweep report MISSED. The copy attached to
    the function is what a reader meets when they ask what the gate does, so it
    is asserted where it lives.
    """
    import inspect

    doc = inspect.getdoc(pii._is_card_number) or ""
    assert "unproven in general" in doc, "the limit must qualify the claim here"
    assert "construction" in doc.lower(), "why the corpus cannot see it"
    assert "#219" in doc, "the standing reminder"
    assert any(w in doc.lower() for w in ("regional", "private-label")), (
        "what would actually be missed")
