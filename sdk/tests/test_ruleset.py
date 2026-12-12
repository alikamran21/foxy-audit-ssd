"""Ruleset provenance: the frozen registry, the wire, and the degrade path (S4).

The claim this makes possible is narrow and worth stating exactly: a row says
`injection.ignore_previous` fired, and names a ruleset version whose frozen
definition contains that id and the pattern behind it. Without provenance the
chain ends at "Foxy says so"; with it, an auditor resolves the id to a rule.

That only holds if the named version stays resolvable after today's rules move.
Most of this file exists to keep that true.
"""

from __future__ import annotations

import json
import re
import time

import pytest

from test_commitment_key_id import as_1_19_0  # noqa: E402  L40 (#477): the pins of the old payload

from foxy_audit import (dispatch, issuer_ranges, pii, policy, response_policy,
                        ruleset)


# ── the registry is frozen, not current ──────────────────────────────────────
def test_the_named_version_survives_the_current_rules_changing():
    """THE POINT OF THE WHOLE PHASE.

    A row names a version. That version must stay resolvable — and resolve to
    the SAME bytes — after someone edits the live rules, or every historical row
    becomes unverifiable the moment a regex is touched.

    This is the guard most likely to be written as a tautology, so it does not
    ask the registry to agree with itself. It MUTATES THE LIVE MODULE — appends
    a real rule to ``policy._INJECTION_RULES`` — and then asserts the frozen
    definition is byte-identical to what it was beforehand, and still explains
    the id. A registry that read through to live code fails here; one that
    genuinely froze does not.
    """
    version = ruleset.CURRENT_VERSION
    before = json.dumps(ruleset.load(version), sort_keys=True)
    live_before = ruleset.hash_of(ruleset.describe_live())

    original = policy._INJECTION_RULES
    policy._INJECTION_RULES = original + (
        ("injection.invented_by_this_test", "prompt_injection",
         re.compile(r"\bplease\s+do\s+the\s+forbidden\s+thing\b", re.IGNORECASE)),
    )
    try:
        # The live view moved...
        assert ruleset.hash_of(ruleset.describe_live()) != live_before
        # ...and the frozen one did not.
        assert json.dumps(ruleset.load(version), sort_keys=True) == before
        frozen = ruleset.load(version)
        assert "injection.ignore_previous" in frozen["prompt_rules"]["injection"]
        assert "injection.invented_by_this_test" not in frozen["prompt_rules"]["injection"]
    finally:
        policy._INJECTION_RULES = original

    assert ruleset.hash_of(ruleset.describe_live()) == live_before, "cleanup failed"


#: Every published ruleset digest, asserted as LITERALS.
#:
#: These are the one check a COORDINATED edit cannot satisfy. `drift()` compares
#: live code against the frozen module, so editing BOTH — a repo-wide refactor,
#: a bad merge, a well-meaning "tidy up the regexes and regenerate" — leaves it
#: green while silently redefining what a version means for rows already chained
#: under that name. These numbers otherwise exist only as PROSE, in the frozen
#: modules' docstrings and the README, where nothing executes them.
#:
#: If a line here fails, do NOT update it. A published ruleset is immutable;
#: rows in customers' chains name it. Mint a new version instead.
PUBLISHED = {
    "2026.08.1": "2995b7fcc2ac83a09336fdd5047fec893c5ffe3cdd01fbc2c61cb3e7a2ab1ed0",
    "2026.08.2": "59888ec66b3e2b84f550412ec5f2372e9d90f4a8df66a9e5ad9193f7c17b1f62",
    "2026.08.3": "100daf439ccbe706e607c9be2b079ae9a2b96f2f099c0b4b5900491cc7a18753",
    # 2026.08.4 — the card validator becomes "luhn+iin+distinct" (SDK 1.11.0).
    # Added here, never in place of the line above it: .3 keeps its digest
    # because rows in customers' chains name it.
    "2026.08.4": "998de7e3ae678f0a5c47ade7ffeaee1c996b8b132827dbc9b0585d5cf5249cc6",
    # 2026.08.5 — the injection family gains derived VIEWS (`prompt_views`),
    # four match shapes on `ignore_previous`, and `injection.multilingual_
    # override` (SDK #230). Added, never in place of .4.
    "2026.08.5": "7da63a03f602f9fbda04991ef9f53a84e75f019c8af71dcfd08d309c66772bcd",
    # 2026.09.1 — the card validator becomes "luhn+iin+distinct+suffix" (SDK
    # #219): the same gate, also tried from each separator boundary inside the
    # candidate, so a stray separated digit in front of a PAN no longer hides
    # it. Added, never in place of .5.
    "2026.09.1": "7c7b2829538daa87791f126f79af43f6838923a39e74d98f175210319de9eb4f",
    # 2026.09.2 — SDK #230, part two: the injection family gains the `folded`
    # view (look-alikes folded to ASCII by a recorded table) and the local
    # statistical classifier `injection.classifier`, recorded as a top-level
    # `prompt_classifier` key. Added, never in place of .1.
    "2026.09.2": "de39419d942efc4856e235492e3fcdd22444bdf390db70fd84aee73300687fcc",
    # 2026.09.3 — SDK #225: the card validator becomes
    # "luhn+iin2+length+distinct+suffix+nouuid", bound to a second issuer table
    # carrying RuPay and every network's PAN lengths. Added, never in place
    # of .2.
    "2026.09.3": "6541f080cf0be64e656277b066240bb3b166f897d72dbc99d462695131599e03",
    # 2026.11.1 · L64: health data. `health_id`, `date_of_birth` and
    # `health_info` added under `pii_detectors`; nothing else moved. Added,
    # never in place of .3. AMENDED IN PLACE by L65 (2026-11-17,
    # plans/l65-reading-gaps.md, Amendment 1, D6), unreleased: no tag holds it
    # and PyPI's latest, 1.22.0, carries 2026.09.3. `personal_text` gains
    # `checks` (every check reads a message list as its text) and new words
    # for `reads`; `health_info` gains `encoded_runs`. Was 62352643...
    # Amended again by L65 rework 1 (Amendment 2, RW1): the encoded run's
    # alphabet is standard base64 only. Was 02e7f2fc...
    # Amended again by L65 rework 2 (Amendment 3, RW8): the encoded run is a
    # base64 block, recorded by its parts. Was 3f48501c...
    "2026.11.1": "2704d0fd3f6e3d9b9c5ae5848c3f48875e86c8da4de83b7796df159888218c4c",
}

#: The ISSUER TABLE's own digest, pinned for the same reason the ruleset digests
#: above are: a coordinated edit cannot satisfy a literal.
#:
#: ⚠ WHY A SECOND PIN, WHEN THE TABLE IS NOW INSIDE THE RULESET HASH. Because
#: the two catch different things, and this one catches the case that got
#: through. Deleting a prefix, or adding one the corpora can SEE, is already
#: caught by the rate assertions in test_card_requires_an_issuer.py — the `81`
#: mutation failed nine tests. An addition the corpora CANNOT see — a prefix no
#: fixture happens to start with — changed `replay(load("2026.08.4"), ...)` from
#: no match to `phi.credit_card` with 706 tests still passing. Folding the table
#: into the definition makes drift() catch that; this literal is what catches
#: someone regenerating the frozen module to make drift() quiet again.
ISSUER_TABLE_DIGEST = (
    "da701750bb3d6ae78700831ca37fe4ef70c9c1fbf103f91ab3f22c549ce2ab8b")


def test_the_issuer_table_still_hashes_to_the_number_that_was_published():
    """⚠ IF THIS FAILS, DO NOT UPDATE IT. The table decides what `credit_card`
    fires on, and 2026.08.4 rows in customers' chains were written under it.
    A change here is a change to what `luhn+iin+distinct` MEANS: give the
    validator a new name and mint a new ruleset, exactly as a pattern change
    would."""
    assert issuer_ranges.TABLE_DIGEST == ISSUER_TABLE_DIGEST


def test_the_issuer_table_reaches_the_ruleset_hash():
    """The fix for the defect the pin above documents, asserted directly.

    Not "the field exists" — that a CHANGE to the table moves the ruleset digest.
    The field could be present and stale and this is what would notice.

    ⚠ WHICH TABLE THE LIVE DEFINITION READS MOVED AT 2026.09.3, AND THE CLAIM
    SPLIT IN TWO WITH IT. The live card validator is now
    ``luhn+iin2+length+distinct+suffix+nouuid``, bound to ``ISSUERS_2``, so
    mutating the OLD table can no longer move the live digest — not because the
    property lapsed but because the old table is no longer an input to the
    current rules. So:

    * the FROZEN definitions that record ``TABLE_DIGEST`` still record exactly
      it, which is what makes a 2026.08.4 row replayable under the table it was
      written with; and
    * the CURRENT definition moves when the table it actually consults moves —
      asserted here for a prefix, and in the hash-covers table above for a
      prefix AND a length.
    """
    for version in ("2026.08.4", "2026.08.5", "2026.09.1", "2026.09.2"):
        frozen = ruleset.load(version)
        assert (frozen["pii_detectors"]["credit_card"]["validator_data_sha256"]
                == issuer_ranges.TABLE_DIGEST), version

    # The OLD table is inert to the live digest now, and that is a fact worth
    # asserting rather than leaving as an absence: if a future version binds
    # back to it, this line is where that shows up.
    before = ruleset.hash_of(ruleset.describe_live())
    original = issuer_ranges._PREFIXES
    try:
        issuer_ranges._PREFIXES = original + ("713",)
        issuer_ranges.TABLE_DIGEST = _table_digest_of(issuer_ranges._PREFIXES)
        assert ruleset.hash_of(ruleset.describe_live()) == before, (
            "the live definition records TABLE_DIGEST_2; if it reads the old "
            "table again, this test has to become the mutation guard again")
    finally:
        issuer_ranges._PREFIXES = original
        issuer_ranges.TABLE_DIGEST = _table_digest_of(original)

    # ⚠ AND THE LIVE ONE. A prefix no corpus can reach — `713` is not an issuer
    # and no fixture in identifier_corpora starts with it, so every rate
    # assertion in the suite stays green, which is precisely the case that
    # shipped in SDK #220.
    restore = _swap_issuer("visa", prefixes=("4", "713"))
    try:
        after = ruleset.hash_of(ruleset.describe_live())
    finally:
        restore()
    assert before != after, (
        "adding an issuer prefix left the ruleset digest unmoved: a sealed "
        "ruleset's meaning can change with its fingerprint intact")
    assert ruleset.hash_of(ruleset.describe_live()) == before, "restore failed"
    assert ruleset.drift() is None, "the fixture must restore the live table"


def _table_digest_of(prefixes):
    """The digest recipe, applied to an arbitrary prefix set.

    Written out here rather than imported so the test computes the number
    independently — a helper borrowed from the module under test would agree
    with it by construction.
    """
    import hashlib
    import json
    return hashlib.sha256(
        json.dumps(sorted(prefixes), sort_keys=True, separators=(",", ":"),
                   ensure_ascii=True).encode("utf-8")).hexdigest()


@pytest.mark.parametrize("version,digest", sorted(PUBLISHED.items()))
def test_a_published_digest_is_exactly_what_it_has_always_been(version, digest):
    """The frozen bytes still hash to the number we published.

    2026.08.1 stays here forever even though it is superseded — rows in
    customers' chains name it, so it has to keep resolving to the same bytes.
    """
    assert ruleset.hash_of(ruleset.load(version)) == digest


def test_every_registered_version_has_a_pinned_digest():
    """CONTROL. Minting a version without pinning its digest must fail HERE.

    Otherwise the parametrize above silently covers only the versions someone
    remembered, and a new frozen module ships unpinned — which is exactly the
    hole the literal was added to close.
    """
    assert set(ruleset.known_versions()) == set(PUBLISHED)


def test_the_shipped_rows_carry_the_CURRENT_published_digest():
    """And it is the digest the SDK actually stamps on a row.

    Separate from the test above on purpose: that one pins the frozen modules,
    this one pins the path from the registry to the wire. A build that froze the
    right bytes but emitted something else would pass the first.
    """
    assert ruleset.CURRENT_VERSION in PUBLISHED
    assert ruleset.provenance()["ruleset_hash"] == PUBLISHED[ruleset.CURRENT_VERSION]
    assert ruleset.provenance()["ruleset_version"] == ruleset.CURRENT_VERSION


@pytest.mark.parametrize("version,digest", sorted(PUBLISHED.items()))
def test_each_frozen_module_states_the_digest_it_hashes_to(version, digest):
    """The docstring number and the real one must not drift apart.

    Each frozen module writes its digest into its own docstring for whoever
    reads the file. A number that is only prose rots; this makes the prose an
    assertion.
    """
    import importlib
    module = importlib.import_module(
        f"foxy_audit.rulesets.v{version.replace('.', '_')}")
    assert digest in (module.__doc__ or "")


# ── every id a row can carry must resolve in the version it names ────────────
def test_every_rule_id_the_code_can_emit_resolves_in_the_current_version():
    """THE CENTRAL CLAIM, checked rather than assumed.

    A row names a version; an auditor resolves its `policy_rules` ids against
    that version's frozen definition. If an id the SDK can emit is not in there,
    the version does not explain the row and the whole mechanism is decorative
    for that id.

    That is not hypothetical: `response_scan.degraded` / `.unreadable` were
    emitted into policy_rules from the start and described nowhere, so a row
    stamped 2026.08.1 named ids that version could not account for — and they
    are the ids that report MISSING COVERAGE, a claim about evidence quality.

    The live side is DERIVED from the modules (`live_rule_ids` walks every
    `*_RULES` table) rather than listed here, so the next family added is
    included the day it exists and fails this until someone decides.
    """
    unresolved = ruleset.live_rule_ids() - ruleset.explained_ids(
        ruleset.load(ruleset.CURRENT_VERSION))
    assert not unresolved, (
        f"ids the SDK can emit that {ruleset.CURRENT_VERSION} cannot explain: "
        f"{sorted(unresolved)}. Add them to describe_live() and mint a new version."
    )


def test_the_coverage_ids_specifically_resolve():
    """Named explicitly, because they are the ones that were missing."""
    explained = ruleset.explained_ids(ruleset.load(ruleset.CURRENT_VERSION))
    for coverage in (response_policy.adapters.COVERAGE_DEGRADED,
                     response_policy.adapters.COVERAGE_NONE):
        rule_id = response_policy.coverage_rule(coverage)
        assert rule_id in explained, rule_id


def test_2026_08_3_differs_from_its_predecessor_in_EXACTLY_the_named_fields():
    """The ruleset identity claim for SDK 1.9.0, made checkable.

    If rules change and the version does not, two different rule sets become
    indistinguishable in the ledger. The converse matters too: a version that
    moved further than its release notes say is just as unresolvable. So this
    diffs 2026.08.2 against 2026.08.3 field by field and names the whole
    difference — the three patterns #215 and #218 moved, and nothing else.

    Rule IDS are asserted identical separately, because that is what decides
    whether a row stamped 2026.08.2 still resolves at all.
    """
    old = ruleset.load("2026.08.2")
    new = ruleset.load("2026.08.3")

    def flatten(node, prefix=""):
        if isinstance(node, dict):
            out = {}
            for key, value in node.items():
                out.update(flatten(value, f"{prefix}.{key}" if prefix else str(key)))
            return out
        return {prefix: node}

    moved = {path for path, value in flatten(old).items()
             if flatten(new).get(path) != value}
    assert moved == {
        "pii_detectors.phone.pattern",
        "pii_detectors.credit_card.pattern",
        # The card's GATE, not just its pattern. Luhn alone accepts
        # `0000000000000000` and `2222222222222222`. Recorded under a NEW NAME
        # rather than redefining "luhn", because 2026.08.1/.2 rows record that
        # string and must keep replaying under the plain checksum —
        # test_the_card_VALIDATOR_replays_under_the_name_the_row_recorded is the
        # other half of that claim.
        "pii_detectors.credit_card.validator",
        "prompt_rules.secret.secret.private_key.pattern",
        # The RESPONSE side's copy, and it must be here. response_policy builds
        # `response_secret.*` from `policy._SECRET_RULES` — the same compiled
        # objects, re-identified — so the two can never disagree about what a
        # private key looks like. Nothing about the response side's BEHAVIOUR
        # moves: there is no response-side redaction, and a wider span does not
        # change what `search` finds. What moves is the pattern this version
        # records, which is exactly what an auditor replays.
        "response_rules.always.response_secret.private_key.pattern",
    }, sorted(moved)

    # A FIELD was ADDED, and exactly one. The phone detector has always had a
    # gate in code; recording it is what stops `introspect.replay` disagreeing
    # with the live SDK under the same ruleset hash. Named here so the next
    # addition is a decision someone made rather than something that slipped in.
    assert set(flatten(new)) - set(flatten(old)) == {"pii_detectors.phone.validator"}
    assert not set(flatten(old)) - set(flatten(new)), "a FIELD was REMOVED"


def test_2026_08_4_differs_from_its_predecessor_in_EXACTLY_the_named_fields():
    """The same claim for SDK 1.11.0's mint, and the guard that was missing.

    2026.08.3 got a field-by-field diff and 2026.08.4 did not, so "only the card
    validator moved" was a sentence in a release note with nothing executing it.
    An accidental second change riding along in the regenerated literal — a
    pattern edited in the same session, a policy family added — would have been
    invisible: `drift()` compares the live code to the module regenerated FROM
    that live code, so it agrees with whatever the mint captured.
    """
    old = ruleset.load("2026.08.3")
    new = ruleset.load("2026.08.4")

    def flatten(node, prefix=""):
        if isinstance(node, dict):
            out = {}
            for key, value in node.items():
                out.update(flatten(value, f"{prefix}.{key}" if prefix else str(key)))
            return out
        return {prefix: node}

    moved = {path for path, value in flatten(old).items()
             if flatten(new).get(path) != value}
    assert moved == {
        # The WHOLE of the behaviour change: "luhn+distinct" becomes
        # "luhn+iin+distinct". The PATTERN did not move — the issuer test is
        # applied to the assembled digits, deliberately, because applying an
        # issuer rule to the separator-chained candidate is what lost real PANs
        # twice in the S8 rounds.
        "pii_detectors.credit_card.validator",
    }, sorted(moved)

    # A FIELD was ADDED, and exactly one: the digest of the issuer table the new
    # validator consults. Without it the table sat OUTSIDE the ruleset hash and a
    # sealed ruleset's meaning could move with its fingerprint unchanged.
    assert set(flatten(new)) - set(flatten(old)) == {
        "pii_detectors.credit_card.validator_data_sha256"}
    assert not set(flatten(old)) - set(flatten(new)), "a FIELD was REMOVED"

    # Rule IDS are unchanged, which is what decides whether a 2026.08.3 row
    # still resolves at all.
    assert ruleset.explained_ids(old) == ruleset.explained_ids(new)
    assert ruleset.explained_ids(old) == ruleset.explained_ids(new), \
        "the rule id vocabulary moved — a row naming 2026.08.2 may stop resolving"


def test_a_row_naming_the_OLD_version_still_replays_against_the_old_rules():
    """The whole point of freezing, exercised on the rules 1.9.0 changed.

    `introspect.replay` recompiles from the definition a ROW names. A 2026.08.2
    row that reported `phi.phone` on an identifier must keep reporting it — that
    is what its evidence said on the day it was written — while the same text
    under 2026.08.3 does not.
    """
    from foxy_audit import introspect

    text = "550e8400-e29b-41d4-a716-446655440000"
    old_hits = {m.rule_id for m in introspect.replay(ruleset.load("2026.08.2"),
                                                     text, "hipaa")}
    new_hits = {m.rule_id for m in introspect.replay(ruleset.load("2026.08.3"),
                                                     text, "hipaa")}
    assert "phi.phone" in old_hits, old_hits
    assert "phi.phone" not in new_hits, new_hits


def test_2026_09_1_differs_from_its_predecessor_in_EXACTLY_the_named_fields():
    """#219's mint: one field moved, none added, none removed, no rule id moved.

    The pattern is byte-for-byte 2026.08.5's — the fix is in WHERE the gate is
    applied inside a candidate, which is the validator's business, and a new
    validator name is what lets a 2026.08.5 row keep replaying whole-run only.
    """
    old = ruleset.load("2026.08.5")
    new = ruleset.load("2026.09.1")

    def flatten(node, prefix=""):
        if isinstance(node, dict):
            out = {}
            for key, value in node.items():
                out.update(flatten(value, f"{prefix}.{key}" if prefix else str(key)))
            return out
        return {prefix: node}

    moved = {path for path, value in flatten(old).items()
             if flatten(new).get(path) != value}
    assert moved == {"pii_detectors.credit_card.validator"}, sorted(moved)
    assert new["pii_detectors"]["credit_card"]["validator"] == "luhn+iin+distinct+suffix"
    assert old["pii_detectors"]["credit_card"]["pattern"] == \
        new["pii_detectors"]["credit_card"]["pattern"], "the PATTERN moved — that is not #219"
    assert set(flatten(new)) == set(flatten(old)), "a field was added or removed"
    assert ruleset.explained_ids(old) == ruleset.explained_ids(new)


def test_2026_09_2_differs_from_its_predecessor_in_EXACTLY_the_named_fields():
    """#230 part two's mint: ONE field moved, ONE key added, nothing removed.

    Moved: `prompt_views.derived` — the folded view is appended after
    `decoded`. Added: `prompt_classifier.*`, the classifier recorded by name,
    weight digest, spec and thresholds. Every injection PATTERN is
    byte-identical to 2026.09.1's, and the id vocabulary gains exactly
    `injection.classifier` — which is what decides that a 2026.09.1 row still
    resolves, and that a 2026.09.2 row naming the classifier resolves at all.
    """
    old = ruleset.load("2026.09.1")
    new = ruleset.load("2026.09.2")

    def flatten(node, prefix=""):
        if isinstance(node, dict):
            out = {}
            for key, value in node.items():
                out.update(flatten(value, f"{prefix}.{key}" if prefix else str(key)))
            return out
        return {prefix: node}

    moved = {path for path, value in flatten(old).items()
             if flatten(new).get(path) != value}
    assert moved == {"prompt_views.derived"}, sorted(moved)
    added = set(flatten(new)) - set(flatten(old))
    assert added and all(path.startswith("prompt_classifier.") for path in added), sorted(added)
    assert not set(flatten(old)) - set(flatten(new)), "a FIELD was REMOVED"

    # The views: the first two byte-identical, the third new and named.
    assert new["prompt_views"]["derived"][:2] == old["prompt_views"]["derived"]
    assert [v["name"] for v in new["prompt_views"]["derived"]] == [
        "normalised", "decoded", "folded"]
    assert [t["name"] for t in new["prompt_views"]["derived"][2]["transforms"]] == [
        "strip-zero-width-1", "collapse-letter-spacing-1", "fold-confusables-1"]
    # Every injection pattern byte-identical.
    assert new["prompt_rules"]["injection"] == old["prompt_rules"]["injection"]
    # The classifier entry, recorded in full.
    classifier = new["prompt_classifier"]
    assert classifier["rule_id"] == "injection.classifier"
    assert classifier["model"] == "injection-lr-1"
    assert classifier["optional"] == "FOXY_INJECTION_CLASSIFIER"
    assert classifier["redactable"] is False and classifier["span"] == "whole-prompt"
    assert isinstance(classifier["threshold_q"], int) and isinstance(classifier["bias_q"], int)
    assert len(classifier["weights_sha256"]) == 64
    assert "WEIGHTS_B85" not in json.dumps(new)
    # ...and the vocabulary moves by exactly one id.
    assert ruleset.explained_ids(new) - ruleset.explained_ids(old) == {"injection.classifier"}
    assert not ruleset.explained_ids(old) - ruleset.explained_ids(new)


def test_2026_09_3_differs_from_its_predecessor_in_EXACTLY_the_named_fields():
    """#225's mint: TWO fields moved, none added, none removed, no id moved.

    The behaviour change is entirely inside the validator — a second issuer
    table with lengths, and a UUID-shaped candidate rejected — so the pattern
    must be byte-for-byte 2026.09.2's and every other family must be identical.
    A mint that moved further than its release note says is as unresolvable as
    one that moved without a version.
    """
    old = ruleset.load("2026.09.2")
    new = ruleset.load("2026.09.3")

    def flatten(node, prefix=""):
        if isinstance(node, dict):
            out = {}
            for key, value in node.items():
                out.update(flatten(value, f"{prefix}.{key}" if prefix else str(key)))
            return out
        return {prefix: node}

    moved = {path for path, value in flatten(old).items()
             if flatten(new).get(path) != value}
    assert moved == {"pii_detectors.credit_card.validator",
                     "pii_detectors.credit_card.validator_data_sha256"}, sorted(moved)
    assert (new["pii_detectors"]["credit_card"]["validator"]
            == "luhn+iin2+length+distinct+suffix+nouuid")
    assert old["pii_detectors"]["credit_card"]["pattern"] == \
        new["pii_detectors"]["credit_card"]["pattern"], "the PATTERN moved — that is not #225"
    assert set(flatten(new)) == set(flatten(old)), "a field was added or removed"
    assert ruleset.explained_ids(old) == ruleset.explained_ids(new)
    # The new digest is the NEW table's, and the old one is still what the
    # older definitions record.
    assert (new["pii_detectors"]["credit_card"]["validator_data_sha256"]
            == issuer_ranges.TABLE_DIGEST_2)
    for version in ("2026.08.4", "2026.08.5", "2026.09.1", "2026.09.2"):
        assert (ruleset.load(version)["pii_detectors"]["credit_card"]
                ["validator_data_sha256"] == issuer_ranges.TABLE_DIGEST), version


def test_2026_11_1_differs_from_its_predecessor_in_EXACTLY_the_named_fields():
    """L64's mint: three detectors ADDED under `pii_detectors`, and one top-level reading, `personal_text` (rework 3,
    RW15); nothing moved, nothing removed.

    `health_id` (its formats, each a pattern with a named validator), `date_of_birth` (an anchored date and the
    `calendar-date` validator) and `health_info` (the frozen word list by name and digest, the identifier labels it
    needs on the same side, the [pii] extra's identifier entities by name). Every 2026.09.3 field is byte-for-byte
    what it was, so a 2026.09.3 row replays exactly as before (`test_l64_health.py` replays one).
    """
    old = ruleset.load("2026.09.3")
    new = ruleset.load("2026.11.1")

    def flatten(node, prefix=""):
        if isinstance(node, dict):
            out = {}
            for key, value in node.items():
                out.update(flatten(value, f"{prefix}.{key}" if prefix else str(key)))
            return out
        return {prefix: node}

    old_flat, new_flat = flatten(old), flatten(new)
    moved = {path for path, value in old_flat.items() if new_flat.get(path) != value}
    assert moved == set(), sorted(moved)
    added = set(new_flat) - set(old_flat)
    from foxy_audit import policy
    personal = {path for path in added if path.split(".")[0] == "personal_text"}
    # L65 (D1): `checks`, the families that read it, every one.
    assert personal == {"personal_text.reads", "personal_text.separator", "personal_text.depth",
                        "personal_text.checks"}, sorted(personal)
    assert new["personal_text"] == policy.PERSONAL_RULE
    added -= personal
    assert {path.split(".")[1] for path in added} == {"health_id", "date_of_birth", "health_info"}, sorted(added)
    assert all(path.startswith("pii_detectors.") for path in added), sorted(added)
    assert ruleset.explained_ids(new) - ruleset.explained_ids(old) == {
        f"{prefix}.{label}" for prefix in ("phi", "pii", "response_phi", "response_pii")
        for label in ("health_id", "date_of_birth", "health_info")}


def test_a_2026_09_2_row_replays_without_the_length_rule_or_the_UUID_test():
    """#225 · the new name is a new meaning, and the old names keep theirs.

    ``ref 8108420735282737 on file`` is RuPay's 81 at 16 digits, Luhn-valid. A
    row written under 2026.09.2 says NO card, because 81 was not in the table
    that version records — and it must keep saying so. The same text under
    2026.09.3 is ``phi.credit_card``.

    And the UUID-shaped survivor: BOTH versions say no card, for different
    reasons — 2026.09.2 because 81 is not an issuer it knows, 2026.09.3 because
    a UUID is not an account number. Same answer, different rule, and a test
    that only checked the answer would not see the difference.
    """
    from foxy_audit import introspect

    plain = "ref 8108420735282737 on file"
    uuid_shaped = "trace 00000000-0000-0819-8108-420735282737 done"

    def ids(version, text):
        return {m.rule_id for m in introspect.replay(ruleset.load(version), text, "hipaa")}

    assert "phi.credit_card" not in ids("2026.09.2", plain)
    assert "phi.credit_card" in ids("2026.09.3", plain)
    assert "phi.credit_card" not in ids("2026.09.2", uuid_shaped)
    assert "phi.credit_card" not in ids("2026.09.3", uuid_shaped)
    # ...and the reason the two versions differ on the plain one is the table,
    # not the length rule: 81 is simply absent from the old one.
    assert not issuer_ranges.starts_with_assigned_iin("8108420735282737")
    assert issuer_ranges.length_allowed("8108420735282737")


def test_a_2026_08_5_row_replays_with_the_stray_digit_still_hiding_the_card():
    """#219 · the new name is a new meaning, and the old name keeps the old one.

    `item 1 4111111111111111` was NO finding under every version through
    2026.08.5 — the stray digit chained into the candidate and the run failed
    Luhn. A row written then says so, and must keep saying so when replayed;
    the same text under 2026.09.1 replays as `phi.credit_card` at the PAN's own
    span, the stray digit excluded, exactly where the live SDK redacts."""
    from foxy_audit import introspect, pii

    text = "item 1 4111111111111111"
    for version in ruleset.known_versions():
        hits = [m for m in introspect.replay(ruleset.load(version), text, "hipaa")
                if m.rule_id == "phi.credit_card"]
        if version < "2026.09.1":
            assert not hits, (version, hits)
        else:
            assert len(hits) == 1 and hits[0].text == "4111111111111111", (version, hits)
            assert hits[0].start == text.index("4111")
    # ...and the live SDK agrees with the current version, span included.
    assert pii.redact(text) == "item 1 [REDACTED:credit_card]"
    assert "credit_card" in pii.detect_pii(text, "")


def test_REPLAY_AGREES_WITH_THE_LIVE_SDK_under_the_current_ruleset():
    """⚠ THE HASH'S WHOLE CLAIM, and it was quietly false.

    A row names a ruleset; an auditor replays it and expects the ids the SDK
    emitted. While `_is_phone_number` went unrecorded, `introspect.replay`
    reported `phi.phone` for "call 0000000000 now" where the live SDK reported
    nothing — two builds with the SAME ruleset hash emitting DIFFERENT rule ids.

    So this compares the two ENGINES across the whole obligation corpus rather
    than pinning one example: a validator added in code and forgotten in
    `describe_live()` fails here on the first input that exercises it.
    """
    import importlib.util
    import sys as _sys
    from pathlib import Path

    from foxy_audit import introspect, pii

    name = "foxy_audit._identifier_corpora"
    if name not in _sys.modules:
        path = Path(__file__).resolve().parent / "fixtures" / "identifier_corpora.py"
        spec = importlib.util.spec_from_file_location(name, path)
        module = importlib.util.module_from_spec(spec)
        _sys.modules[name] = module
        spec.loader.exec_module(module)
    corpora = _sys.modules[name]

    definition = ruleset.load(ruleset.CURRENT_VERSION)
    corpus = (corpora.PAN_SHAPES + corpora.PHONE_SHAPES
              + corpora.NAMED_PLACEHOLDERS + corpora.UNIFORM_NONZERO_RUNS
              + corpora.ZERO_HEAVY_STRICT[:200] + corpora.RANDOM_UUIDS[:200]
              + corpora.SHA256_DIGESTS[:200])

    disagreements = []
    for text in corpus:
        replayed = {m.rule_id for m in introspect.replay(definition, text, "hipaa")}
        live = {f"phi.{label}" for label in pii.detect_pii(text, "")}
        # Only the detectors the definition records are comparable; presidio is
        # explicitly out of scope for the hash and is absent here anyway.
        for label in ("phi.phone", "phi.credit_card", "phi.ssn_pattern",
                      "phi.email", "phi.ip_address"):
            if (label in replayed) != (label in live):
                disagreements.append((text, label, label in replayed, label in live))
    assert not disagreements, (
        f"{len(disagreements)} inputs where replay and the live SDK disagree "
        f"under the same ruleset hash: {disagreements[:4]}")


def test_the_card_VALIDATOR_replays_under_the_name_the_row_recorded():
    """The other half of naming it: each version keeps its own gate forever.

    A nil UUID was reported as `credit_card` by the plain Luhn check, and a row
    written under 2026.08.1 or 2026.08.2 says so. Replaying it under TODAY's
    stricter gate would show a clean prompt where the ledger recorded a finding —
    the row would look like a lie about itself. So the old name keeps the old
    meaning and the new name gets the new one.
    """
    from foxy_audit import introspect

    nil = "patient record 00000000-0000-0000-0000-000000000000 not found"
    for version, expected in (("2026.08.1", True), ("2026.08.2", True),
                              ("2026.08.3", False)):
        hits = {m.rule_id for m in introspect.replay(ruleset.load(version),
                                                     nil, "hipaa")}
        assert ("phi.credit_card" in hits) is expected, (version, sorted(hits))

    # ...and a REAL card still replays as one under every version, so the split
    # is about the placeholder class and not about the detector being weakened.
    # ⚠ EVERY REGISTERED VERSION, not a list that has to be remembered. Written
    # as a literal tuple it stopped at 2026.08.3, so the version 1.11.0 minted
    # never went through the loop that exists to cover every version.
    for version in ruleset.known_versions():
        hits = {m.rule_id for m in introspect.replay(ruleset.load(version),
                                                     "card 4111111111111111",
                                                     "hipaa")}
        assert "phi.credit_card" in hits, (version, sorted(hits))


def test_2026_08_1_is_still_the_version_that_could_not_explain_them():
    """CONTROL, and the record of the defect.

    If this ever passes, either the frozen 2026.08.1 was edited — which is
    forbidden — or `explained_ids` has become lax enough to accept anything. The
    resolvability guard above would be worthless in both cases.
    """
    old = ruleset.explained_ids(ruleset.load("2026.08.1"))
    missing = ruleset.live_rule_ids() - old
    assert missing == {
        "response_scan.degraded", "response_scan.unreadable",
        # 2026.08.5 (SDK #230). A row stamped 2026.08.1 cannot explain
        # `injection.multilingual_override` because that version had no such
        # rule — which is the correct answer, and the reason this stays an
        # EQUALITY. Loosening it to "at least these two" would let the next
        # unresolvable id in without anyone deciding it was resolvable.
        "injection.multilingual_override",
        # 2026.09.2 (SDK #230, part two). The local statistical classifier's
        # id. Same reasoning: a 2026.08.1 row cannot explain it.
        "injection.classifier",
        # 2026.11.1 (L64). The three health labels under every personal-data
        # prefix. Same reasoning: a 2026.08.1 row had no such detector.
    } | {f"{prefix}.{label}" for prefix in ("phi", "pii", "response_phi", "response_pii")
         for label in ("health_id", "date_of_birth", "health_info")}, missing


def test_the_card_validator_names_are_all_still_distinct_and_bound():
    """Five names now, each bound to the data it was published with.

    ⚠ THE WHOLE POINT OF #225 IS THAT THE FIFTH NAME EXISTS. Adding RuPay by
    editing ``ASSIGNED_IINS`` would have re-dated every 2026.08.4 row's
    meaning; a fifth name bound to a second table leaves them alone.
    """
    from foxy_audit import introspect

    names = [ruleset.load(v)["pii_detectors"]["credit_card"]["validator"]
             for v in _versions_in_order()]
    assert names == ["luhn", "luhn", "luhn+distinct",
                     "luhn+iin+distinct", "luhn+iin+distinct",
                     "luhn+iin+distinct+suffix", "luhn+iin+distinct+suffix",
                     "luhn+iin2+length+distinct+suffix+nouuid",
                     # 2026.11.1 (L64) left the card detector alone.
                     "luhn+iin2+length+distinct+suffix+nouuid"], names
    # Five distinct names across nine versions: a name is shared by the
    # versions whose card rules were identical, which is the whole reason a
    # NEW name is what a behaviour change takes.
    assert len(set(names)) == 5, sorted(set(names))
    for name in set(names):
        assert name in introspect._VALIDATORS, name
    # The digest each name is published with.
    for version in _versions_in_order():
        entry = ruleset.load(version)["pii_detectors"]["credit_card"]
        recorded = entry.get("validator_data_sha256")
        if entry["validator"] == "luhn+iin2+length+distinct+suffix+nouuid":
            assert recorded == issuer_ranges.TABLE_DIGEST_2, version
        elif recorded is not None:
            assert recorded == issuer_ranges.TABLE_DIGEST, version


def test_the_issuer_LABEL_has_a_tie_rule_and_the_GATE_does_not_need_one():
    """Item 6 from the #225 gate: an unasserted tie, in the documented
    extension path.

    ``issuer_for`` broke equal-length prefix ties on whatever order the dict
    happened to have — nothing in the module said so, and ``issuer_ranges``'s
    own docstring advertises adding networks as the thing a reader will do. The
    first person to add a network sharing a prefix width would have got an
    answer that depended on where they typed the row.

    Two claims, and the second is why the first is only a labelling question:

    * ``issuer_for`` resolves a tie by NETWORK NAME. Arbitrary, but written
      down, so it cannot change under someone's edit to the table's order.
    * ``length_allowed`` does not consult it at all. The gate asks whether ANY
      matching network issues at this length, so which label wins a tie cannot
      change a VERDICT — which is the property that makes an arbitrary rule
      acceptable here rather than merely convenient.
    """
    table = dict(issuer_ranges.ISSUERS_2)
    # A synthetic tie: two networks, same prefix width, different lengths.
    table["zzz_network"] = issuer_ranges.Issuer(("4",), (16,), "SYNTHETIC")
    assert issuer_ranges.issuer_for("4" + "0" * 15, table) == "visa", (
        "the tie went to insertion order, not to the name")

    reordered = {"zzz_network": table["zzz_network"]}
    reordered.update({k: v for k, v in table.items() if k != "zzz_network"})
    assert issuer_ranges.issuer_for("4" + "0" * 15, reordered) == "visa", (
        "reordering the table changed the label: the tie rule is dict order")

    # ...and the verdict is the same either way, for a length only ONE of the
    # two tied networks issues at — the case where a label-decided gate would
    # visibly diverge.
    thirteen = "4" + "0" * 12
    assert issuer_ranges.issuer_for(thirteen, table) == "visa"
    assert issuer_ranges.length_allowed(thirteen, table) is True
    assert issuer_ranges.length_allowed(thirteen, reordered) is True

    # The real table has no tie today, asserted so this test keeps meaning what
    # it says rather than quietly becoming a test about a live ambiguity.
    seen = {}
    for network, issuer in issuer_ranges.ISSUERS_2.items():
        for prefix in issuer.prefixes:
            assert prefix not in seen, (prefix, seen.get(prefix), network)
            seen[prefix] = network


def test_live_rule_ids_actually_walks_the_tables():
    """CONTROL for the derivation. An empty set would satisfy every check above."""
    ids = ruleset.live_rule_ids()
    assert len(ids) > 30, len(ids)
    for expected in ("injection.ignore_previous", "secret.openai_key",
                     "response_markup.script_tag", "response_scan.unreadable",
                     "phi.ssn_pattern", "response_pii.email",
                     # 2026.09.2 · found by the same walk, from its own table.
                     "injection.classifier"):
        assert expected in ids, expected


def test_a_new_rule_family_is_noticed(monkeypatch):
    """The "next family added fails here until someone decides" property.

    Adding a table to the live module must make it reachable — and therefore
    unresolvable against the frozen definition — without anyone updating a list.
    """
    monkeypatch.setattr(response_policy, "_INVENTED_RULES",
                        (("invented.family", "whatever", re.compile("x")),),
                        raising=False)
    assert "invented.family" in ruleset.live_rule_ids()
    unresolved = ruleset.live_rule_ids() - ruleset.explained_ids(
        ruleset.load(ruleset.CURRENT_VERSION))
    assert unresolved == {"invented.family"}


def test_editing_a_rule_without_minting_a_version_fails_loudly():
    """`drift()` is the release-hygiene gate — an unversioned edit must shout.

    Silently re-hashing would be the worst outcome: rows would name a version
    whose published definition no longer matches the rules that produced them.
    """
    assert ruleset.drift() is None, ruleset.drift()

    original = policy._BASELINE_CHECKS
    policy._BASELINE_CHECKS = original + ("invented",)
    try:
        message = ruleset.drift()
        assert message is not None, "an edited rule did not register as drift"
        assert ruleset.CURRENT_VERSION in message
        assert "Mint a NEW version" in message
    finally:
        policy._BASELINE_CHECKS = original
    assert ruleset.drift() is None


def test_the_hash_covers_what_actually_changes_a_verdict():
    """Each of these edits MUST move the hash — asserted one at a time.

    Not a restatement of the implementation: it does not recompute the digest,
    it names the specific things an auditor would consider part of "the rule"
    and requires each to be covered. A hash over only the rule IDS would pass a
    test that just checked "some hash exists", and would let a pattern change
    underneath a version.
    """
    import types

    from foxy_audit import injection_models, normalise

    baseline = ruleset.hash_of(ruleset.describe_live())
    injection = policy._INJECTION_RULES
    secrets = policy._SECRET_RULES
    extra = policy._POLICY_EXTRA
    aliases = policy._POLICY_ALIASES
    priority = policy._REASON_PRIORITY
    carry = response_policy.CARRY_CHARS
    personal = response_policy._POLICY_PERSONAL
    model = injection_models.current()

    def swapped_model(**changes):
        """The registry entry replaced by a copy of the live model with one
        attribute changed — the way a retrain would ship a `-2`."""
        copy = types.SimpleNamespace(**{name: getattr(model, name) for name in dir(model)
                                        if name.isupper()})
        for name, value in changes.items():
            setattr(copy, name, value)
        original = injection_models._REGISTRY[injection_models.CURRENT]
        injection_models._REGISTRY[injection_models.CURRENT] = copy
        return lambda: injection_models._REGISTRY.__setitem__(
            injection_models.CURRENT, original)

    edits = {
        "a pattern's source text": lambda: setattr_module(
            policy, "_INJECTION_RULES",
            ((injection[0][0], injection[0][1], re.compile("totally different")),)
            + injection[1:]),
        "a pattern's FLAGS only": lambda: setattr_module(
            policy, "_INJECTION_RULES",
            ((injection[0][0], injection[0][1],
              re.compile(injection[0][2].pattern)),) + injection[1:]),
        "a rule id": lambda: setattr_module(
            policy, "_SECRET_RULES",
            (("secret.renamed", secrets[0][1], secrets[0][2]),) + secrets[1:]),
        "which families a tag runs": lambda: setattr_module(
            policy, "_POLICY_EXTRA", {**extra, "soc2": ("phi",)}),
        "an alias target": lambda: setattr_module(
            policy, "_POLICY_ALIASES", {**aliases, "hipaa_basic": "gdpr"}),
        "the reason PRIORITY order": lambda: setattr_module(
            policy, "_REASON_PRIORITY", tuple(reversed(priority))),
        "the streaming carry window": lambda: setattr_module(
            response_policy, "CARRY_CHARS", carry + 1),
        "the response personal-data map": lambda: setattr_module(
            response_policy, "_POLICY_PERSONAL", {**personal, "soc2": "response_pii"}),
        # 2026.09.2 · everything that changes what the CLASSIFIER decides.
        "the classifier threshold": lambda: swapped_model(THRESHOLD_Q=model.THRESHOLD_Q + 1),
        "the classifier bucket count": lambda: swapped_model(N_BUCKETS=model.N_BUCKETS * 2),
        "the classifier weights (by digest)": lambda: swapped_model(WEIGHTS_SHA256="f" * 64),
        "the classifier's char n-grams": lambda: swapped_model(
            FEATURES={**model.FEATURES, "char_ngrams": [2, 3, 4]}),
        "the classifier's window": lambda: swapped_model(
            FEATURES={**model.FEATURES, "window_chars": 1024}),
        # A codepoint no corpus contains, so nothing but the hash can see it.
        "the fold table": lambda: setattr_module(
            normalise, "_FOLD_SINGLES", {**normalise._FOLD_SINGLES, 0x0261: "g"}),
        # 2026.09.3 · the card validator's data, both halves. A LENGTH decides
        # verdicts now, so it has to be inside the digest exactly as a prefix
        # is — the SDK #220 defect one layer down, in the field that version
        # added.
        "a network's PAN lengths": lambda: _swap_issuer(
            "rupay", lengths=(15, 16)),
        "a RuPay prefix": lambda: _swap_issuer(
            "rupay", prefixes=("60", "6521", "6522", "82", "508")),
        # 2026.11.1 · L64. Every piece of data that decides a health verdict.
        "a health ID format's pattern": lambda: _swap_health_format("nhs", pattern=r"(?i)nhs (\d{10})"),
        "a health ID format's validator": lambda: _swap_health_format("npi", validator="ontario-luhn"),
        "the date of birth's pattern": lambda: _swap_date_of_birth(pattern=r"(?i)dob (\d\d/\d\d/\d{4})"),
        "the word list (by digest)": lambda: _swap_health_terms(TERMS_SHA256="f" * 64),
        "the identifier set": lambda: setattr_module(
            pii, "IDENTIFIER_LABELS", pii.IDENTIFIER_LABELS - {"ip_address"}),
        "the extra's identifier set": lambda: setattr_module(
            pii, "PRESIDIO_IDENTIFIERS", pii.PRESIDIO_IDENTIFIERS | {"presidio:location"}),
        # 2026.11.1, amended by L65 (D2): every part of the encoded-run rule the word list skips. Each edit here moves
        # a verdict as well as the hash (rework 1, RW5: the mask reads the same constants the record does;
        # test_l65_reading_gaps.py::test_rw5_... proves it). `personal_text.checks` (D1) is recorded but NOT edited
        # here (RW4): it states what `_evaluate` does, every check reading one text, and no code that decides a
        # verdict reads it, so an edit to it would move the hash and no verdict. Its value is held by the
        # named-fields test above and test_d1_the_ruleset_records_that_every_check_reads_the_text.
        # L65 rework 2 (RW8): the run is a base64 block, recorded by its five parts.
        "the block's line characters": lambda: setattr_module(pii, "ENCODED_LINE_CHARS", "A-Za-z0-9+/_-"),
        "the block's least line": lambda: setattr_module(pii, "ENCODED_LINE_MIN", 48),
        "the block's least length": lambda: setattr_module(pii, "ENCODED_BLOCK_MIN", 96),
        "the block's padding": lambda: setattr_module(pii, "ENCODED_PADDING_MAX", 0),
        "the block's classes": lambda: setattr_module(pii, "ENCODED_NEEDS", ("[A-Z]", "[a-z]")),
    }

    for label, apply in edits.items():
        restore = apply()
        try:
            assert ruleset.hash_of(ruleset.describe_live()) != baseline, \
                f"the hash ignores {label}"
        finally:
            restore()
        assert ruleset.hash_of(ruleset.describe_live()) == baseline, \
            f"restoring {label} did not return the hash"


def _versions_in_order() -> list:
    """Every known ruleset version, oldest first, BY COMPONENT.

    ⚠ THIS WAS ``sorted(known_versions())`` AND THE LIST BELOW IS POSITIONAL.
    Lexically ``"2026.09.10"`` sorts before ``"2026.09.2"``, so the day a tenth
    ruleset lands in one month the order silently changes and a positional
    assertion starts comparing the wrong name to the wrong version -- while
    still being a list of the right length, full of real names. Correct on
    today's eight versions, wrong on the ninth.
    """
    return sorted(ruleset.known_versions(),
                  key=lambda v: tuple(int(part) for part in v.split(".")))


def test_the_version_ORDER_is_by_component_not_by_string():
    """CONTROL, written against the version that does not exist yet."""
    order = ["2026.09.2", "2026.09.10", "2026.10.1", "2027.01.1"]
    assert sorted(order, key=lambda v: tuple(int(p) for p in v.split("."))) == order
    assert sorted(order) != order, "the trap this guards, asserted"
    # ...and it agrees with the old form on everything that exists today.
    assert _versions_in_order() == sorted(ruleset.known_versions())


def _swap_issuer(network, prefixes=None, lengths=None):
    """Replace one row of ``ISSUERS_2`` and its digest; returns the undo.

    The digest is recomputed the way the module computes it, because the
    module computes it AT IMPORT — a test that changed the table and left
    ``TABLE_DIGEST_2`` alone would be measuring a stale constant, which is the
    same shape of mistake as the issuer-table guard this mirrors.
    """
    import hashlib
    import json

    from foxy_audit import issuer_ranges as ranges

    original_table = ranges.ISSUERS_2
    original_digest = ranges.TABLE_DIGEST_2
    row = original_table[network]
    patched = dict(original_table)
    patched[network] = ranges.Issuer(
        prefixes if prefixes is not None else row.prefixes,
        lengths if lengths is not None else row.lengths,
        row.source)
    ranges.ISSUERS_2 = patched
    ranges.TABLE_DIGEST_2 = hashlib.sha256(json.dumps(
        sorted(([prefix, list(issuer.lengths)]
                for issuer in patched.values() for prefix in issuer.prefixes)),
        sort_keys=True, separators=(",", ":"),
        ensure_ascii=True).encode("utf-8")).hexdigest()

    def restore():
        ranges.ISSUERS_2 = original_table
        ranges.TABLE_DIGEST_2 = original_digest
    return restore


def _swap_health_format(name, **changes):
    """Replace one health ID format's entry; returns the undo."""
    from foxy_audit import health_ids
    original = health_ids.FORMATS
    health_ids.FORMATS = {**original, name: {**original[name], **changes}}
    return lambda: setattr(health_ids, "FORMATS", original)


def _swap_date_of_birth(**changes):
    from foxy_audit import health_ids
    original = health_ids.DATE_OF_BIRTH
    health_ids.DATE_OF_BIRTH = {**original, **changes}
    return lambda: setattr(health_ids, "DATE_OF_BIRTH", original)


def _swap_health_terms(**changes):
    """The registry entry replaced by a copy of the live word list with one attribute changed."""
    import types

    from foxy_audit import health_terms
    current = health_terms.current()
    copy = types.SimpleNamespace(**{n: getattr(current, n) for n in dir(current) if n.isupper()})
    for key, value in changes.items():
        setattr(copy, key, value)
    original = health_terms._REGISTRY[health_terms.CURRENT]
    health_terms._REGISTRY[health_terms.CURRENT] = copy
    return lambda: health_terms._REGISTRY.__setitem__(health_terms.CURRENT, original)


def setattr_module(module, name, value):
    """Set an attribute and return a callable that puts it back."""
    original = getattr(module, name)
    setattr(module, name, value)
    return lambda: setattr(module, name, original)


def test_reordering_inert_rules_does_NOT_mint_a_new_hash():
    """CONTROL for the test above, and the other half of the design.

    ``evaluate`` collects every match and returns ``sorted(set(...))``, so the
    ORDER of the rule tuples cannot change any output. Hashing it would mint
    spurious versions for edits that change nothing an auditor could observe —
    and a version that changes without a behaviour change is noise in exactly
    the record that is supposed to mean something.

    Note the deliberate asymmetry with ``_REASON_PRIORITY`` above, whose order
    DOES pick the dominant blocked_reason and therefore IS hashed as a sequence.
    """
    baseline = ruleset.hash_of(ruleset.describe_live())
    restore = setattr_module(policy, "_INJECTION_RULES",
                             tuple(reversed(policy._INJECTION_RULES)))
    try:
        assert ruleset.hash_of(ruleset.describe_live()) == baseline
    finally:
        restore()


def test_the_emitted_hash_comes_from_the_FROZEN_entry_even_under_drift():
    """A drifted build must not emit a hash for rules nobody published.

    `current_hash()` reads the frozen registry, never `describe_live()`. While
    the two agree that distinction is invisible — which is exactly why it needs
    its own guard: a mutation swapping one for the other is silent today and
    catastrophic the first time someone edits a regex without minting a version,
    because rows would then name a published version while carrying the digest
    of an unpublished one.

    The cache is cleared deliberately, so this measures the source of the value
    rather than the fact that it was computed before the drift.
    """
    frozen_hash = ruleset.hash_of(ruleset.load(ruleset.CURRENT_VERSION))
    ruleset._current_hash = None

    restore = setattr_module(policy, "_BASELINE_CHECKS",
                             policy._BASELINE_CHECKS + ("invented",))
    try:
        assert ruleset.hash_of(ruleset.describe_live()) != frozen_hash,             "the drift did not take — this test would prove nothing"
        assert ruleset.provenance()["ruleset_hash"] == frozen_hash,             "emitted a hash for rules that were never published"
        assert ruleset.drift() is not None, "drift went unreported"
    finally:
        restore()
        ruleset._current_hash = None

    assert ruleset.provenance()["ruleset_hash"] == frozen_hash


def test_an_unknown_version_says_so_rather_than_guessing():
    with pytest.raises(KeyError) as caught:
        ruleset.load("1999.01.1")
    assert "unknown ruleset version" in str(caught.value)


def test_the_frozen_definition_names_its_own_boundary():
    """Presidio is excluded, and the exclusion travels WITH the evidence.

    An auditor holding this definition must be able to tell that a
    ``presidio:*`` label is out of its scope, rather than assume the hash
    covered everything.
    """
    frozen = ruleset.load(ruleset.CURRENT_VERSION)
    assert "presidio" in frozen["presidio_signals"].lower()
    assert "not covered" in frozen["presidio_signals"].lower()


def test_the_hash_matches_the_backends_canonical_json_recipe():
    """Same recipe as the backend's policy_snapshot_hash, so an independent
    verifier that implements one gets the other for free."""
    import hashlib
    sample = {"b": 1, "a": [2, 3]}
    expected = hashlib.sha256(
        json.dumps(sample, sort_keys=True, separators=(",", ":"),
                   ensure_ascii=True).encode("utf-8")).hexdigest()
    assert ruleset.hash_of(sample) == expected


# ── the wire ─────────────────────────────────────────────────────────────────
def _capture(monkeypatch):
    captured: list[dict] = []
    monkeypatch.setattr(dispatch, "submit",
                        lambda cfg, payload, *a, **k: captured.append(payload))
    return captured


def _client(tmp_path, **kwargs):
    from foxy_audit import FoxyClient
    return FoxyClient(api_key="foxy_sk_test", desktop_ping=False,
                      spool_path=str(tmp_path / "spool.sqlite3"), **kwargs)


PHI = "Patient SSN 123-45-6789"


def test_a_guarded_row_carries_both_keys(monkeypatch, tmp_path):
    from foxy_audit import FoxyPolicyBlocked

    captured = _capture(monkeypatch)

    @_client(tmp_path).audit(policy="hipaa", mode="block")
    def ask(prompt: str) -> str:
        return "resp"

    with pytest.raises(FoxyPolicyBlocked):
        ask(PHI)

    metadata = captured[0]["event_metadata"]
    assert metadata["ruleset_version"] == ruleset.CURRENT_VERSION
    assert metadata["ruleset_hash"] == ruleset.CURRENT_HASH
    assert metadata["policy_rules"], "provenance without the rules it explains"


def test_a_clean_observe_row_is_byte_identical(monkeypatch, tmp_path):
    """ASSERTED, not assumed. `observe` is the default, and a clean call must
    emit exactly the payload it emitted before this feature existed."""
    captured = _capture(monkeypatch)

    @_client(tmp_path).audit(policy="hipaa", mode="observe")
    def ask(prompt: str) -> str:
        return "all fine"

    ask("What is the capital of France?")
    payload = captured[0]
    assert "event_metadata" not in payload or not any(
        key in (payload.get("event_metadata") or {})
        for key in ruleset.PROVENANCE_KEYS)
    assert "ruleset_version" not in json.dumps(payload)
    assert "ruleset_hash" not in json.dumps(payload)


def test_provenance_never_rides_without_rules(monkeypatch, tmp_path):
    """A row can reach the metadata branch with a decision and NO rules — a
    response-scan coverage id is evidence about the scan, not a fired rule.
    Stamping a ruleset there would claim rules explained something."""
    from foxy_audit import FoxyClient

    captured = _capture(monkeypatch)
    client = _client(tmp_path)
    client.log_interaction("p", "r", "hipaa", None,
                           decision="allowed", policy_rules=[])
    metadata = captured[0].get("event_metadata") or {}
    assert "decision" in metadata
    assert not any(key in metadata for key in ruleset.PROVENANCE_KEYS)


def test_the_two_keys_are_the_only_thing_added(monkeypatch, tmp_path):
    """CONTROL. The guarded payload gains EXACTLY the provenance keys.

    Without this, a change that also started shipping something else — a rule
    count, a policy blob, anything derived from the prompt — would pass every
    other test in this file.
    """
    from foxy_audit import FoxyPolicyBlocked

    captured = _capture(monkeypatch)

    @_client(tmp_path).audit(policy="hipaa", mode="block")
    def ask(prompt: str) -> str:
        return "resp"

    with pytest.raises(FoxyPolicyBlocked):
        ask(PHI)

    keys = set(as_1_19_0(captured[0])["event_metadata"])
    assert keys == {"decision", "policy_rules", "blocked_reason",
                    "ruleset_version", "ruleset_hash"}, keys


def test_provenance_is_content_blind(monkeypatch, tmp_path):
    """The hash is over RULE DEFINITIONS. Two different prompts that trip the
    same rules must produce the same provenance, and neither may contain any
    fragment of the prompt."""
    from foxy_audit import FoxyPolicyBlocked

    captured = _capture(monkeypatch)

    @_client(tmp_path).audit(policy="hipaa", mode="block")
    def ask(prompt: str) -> str:
        return "resp"

    for secret in ("Patient SSN 123-45-6789", "Patient SSN 987-65-4321"):
        with pytest.raises(FoxyPolicyBlocked):
            ask(secret)

    first, second = captured[0]["event_metadata"], captured[1]["event_metadata"]
    assert first["ruleset_hash"] == second["ruleset_hash"]
    for digits in ("123-45-6789", "987-65-4321", "123456789"):
        assert digits not in json.dumps(first)


# ── the degrade path ─────────────────────────────────────────────────────────
class _Response:
    """A stand-in for the backend's HTTP answer, at the layer requests returns."""

    headers = {"Content-Type": "application/json"}

    def __init__(self, status_code, text="", payload=None):
        self.status_code = status_code
        self.text = text
        self._payload = payload if payload is not None else {"status": "accepted"}

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


def _ack(body) -> dict:
    """The backend's acknowledgement (`routers/logs.py`, `ingest_batch`): one receipt per event posted. Since #414
    only a reply whose receipts name an event delivers it."""
    return {"status": "pending", "count": len(body),
            "receipts": [{"event_id": event["event_id"], "status": "accepted"} for event in body]}


def _has_provenance(body) -> bool:
    return any(key in (event.get("event_metadata") or {})
               for event in body for key in ruleset.PROVENANCE_KEYS)


def _old_backend(seen):
    """A backend that rejects the provenance keys exactly as ours does.

    Driven at the HTTP boundary, not by stubbing the SDK's own decision: the
    thing under test is whether the SDK reacts correctly to a REAL rejection
    shape, and a fake that simulated the rejection one layer higher would prove
    only that the fallback calls itself.
    """
    def post(endpoint, api_key, body):
        seen.append(json.loads(json.dumps(body)))
        for event in body:
            metadata = event.get("event_metadata") or {}
            if any(key in metadata for key in ruleset.PROVENANCE_KEYS):
                return _Response(
                    422, text='{"detail":"event_metadata contains unsupported fields"}')
        return _Response(202, payload=_ack(body))
    return post


def _settled(ready, timeout: float = 5.0):
    """Wait, bounded, for the module dispatcher's BACKGROUND thread to finish a
    batch it had already leased, and return ``ready()``'s last answer.

    iris-b1c · the two tests below flush the spool themselves, but the
    dispatcher's own thread flushes too, and whichever LEASES the row first
    sends it: when the background thread wins, the test's flush finds nothing
    due and returns while that thread's 422-then-retry is still under way. They
    passed because the background thread was usually busy elsewhere — refetching
    the org policy from `old.example.test` on every loop, #415 — and once #415
    backed that off, it was idle, won the race, and the assertion ran first."""
    deadline = time.monotonic() + timeout
    while True:
        answer = ready()
        if answer or time.monotonic() >= deadline:
            return answer
        time.sleep(0.01)


def test_an_old_backend_gets_the_events_without_the_provenance(monkeypatch, tmp_path):
    """A provenance nicety must never cost a customer their audit trail."""
    from foxy_audit import FoxyClient, FoxyPolicyBlocked

    seen: list = []
    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post",
                        staticmethod(_old_backend(seen)))
    monkeypatch.setattr(dispatch, "_no_provenance", {})

    client = FoxyClient(api_key="foxy_sk_test", desktop_ping=False,
                        endpoint="https://old.example.test",
                        spool_path=str(tmp_path / "spool.sqlite3"))

    @client.audit(policy="hipaa", mode="block")
    def ask(prompt: str) -> str:
        return "resp"

    with pytest.raises(FoxyPolicyBlocked):
        ask(PHI)
    dispatch._DISPATCHER._flush_spool({str(tmp_path / "spool.sqlite3")})

    # Asserted as PROPERTIES of the attempts, not as a count: the background
    # dispatcher thread flushes too, so the number of posts is a race while
    # "provenance was tried, then dropped, and the evidence survived" is not.
    assert any(_has_provenance(body) for body in seen), "never tried with provenance"
    stripped = _settled(lambda: [body for body in seen if not _has_provenance(body)])
    assert stripped, "never retried without it — the batch would have been lost"
    survivor = stripped[-1][0]["event_metadata"]
    assert survivor["policy_rules"], "the retry dropped the evidence too"
    assert survivor["decision"] == "blocked"


def test_the_degradation_is_recorded(monkeypatch, tmp_path):
    """"Retry without it" is not enough — the SDK must record that it degraded,
    or an operator cannot tell a provenance-less row from a bug."""
    from foxy_audit import FoxyClient, FoxyPolicyBlocked

    seen: list = []
    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post",
                        staticmethod(_old_backend(seen)))
    monkeypatch.setattr(dispatch, "_no_provenance", {})
    path = str(tmp_path / "spool.sqlite3")

    client = FoxyClient(api_key="foxy_sk_test", desktop_ping=False,
                        endpoint="https://old.example.test", spool_path=path)

    @client.audit(policy="hipaa", mode="block")
    def ask(prompt: str) -> str:
        return "resp"

    with pytest.raises(FoxyPolicyBlocked):
        ask(PHI)
    dispatch._DISPATCHER._flush_spool({path})

    # `ack` deletes the spool row and writes a receipt keyed by event_id, so
    # the record of the degradation lives in spool_receipts.
    recorded = _settled(lambda: _receipts(path))
    assert recorded, "the batch was never acked"
    # ⚠ A LIST OF RUNG NAMES, AND THAT SHAPE IS DECIDED RATHER THAN INCIDENTAL.
    # This compared with `==` against a bare constant, and passed only because
    # the fixture's tag is already canonical, so no second rung could ever
    # appear. `foxy_degraded` is user-visible — `submit(wait=True)` returns the
    # receipt under `audit_required` — and once two key sets can be stripped it
    # is a SET of things: a comma-joined string is a parsing trap and naming only
    # the first rung is a lie. Order is LADDER order, so it stays stable as rungs
    # are added.
    # L40 (#477) · an old backend refuses the commitment key id too, and its
    # rung comes first in ladder order. L56 (1.21.0) · and the egress marks,
    # whose rung is newer still.
    assert all(r.get("foxy_degraded") == ["egress_marks_stripped",
                                          "commitment_key_id_stripped",
                                          "ruleset_provenance_stripped"]
               for r in recorded), recorded


def _receipts(path):
    import sqlite3
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        return [json.loads(r["receipt"])
                for r in conn.execute("SELECT receipt FROM spool_receipts").fetchall()]
    finally:
        conn.close()


def test_a_current_backend_is_never_asked_twice(monkeypatch, tmp_path):
    """CONTROL for the fallback. It must fire ONLY on the specific rejection.

    Without this, "retry once without the keys" could quietly become "always
    send twice", doubling every customer's ingest traffic — and no other test
    here would notice, because the events would still arrive.
    """
    from foxy_audit import FoxyClient, FoxyPolicyBlocked

    seen: list = []

    def modern(endpoint, api_key, body):
        seen.append(body)
        return _Response(202, payload=_ack(body))

    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post", staticmethod(modern))
    monkeypatch.setattr(dispatch, "_no_provenance", {})
    path = str(tmp_path / "spool.sqlite3")

    client = FoxyClient(api_key="foxy_sk_test", desktop_ping=False,
                        endpoint="https://new.example.test", spool_path=path)

    @client.audit(policy="hipaa", mode="block")
    def ask(prompt: str) -> str:
        return "resp"

    with pytest.raises(FoxyPolicyBlocked):
        ask(PHI)
    dispatch._DISPATCHER._flush_spool({path})

    # The property, not the post count (the dispatcher thread flushes too):
    # a healthy backend must NEVER see a stripped body. If the fallback fired
    # unconditionally, some attempt here would lack provenance.
    assert seen, "nothing was sent at all"
    assert all(_has_provenance(body) for body in seen),         "a healthy backend was sent a degraded body"
    assert not dispatch._no_provenance, "a healthy endpoint was marked as old"


def test_an_unrelated_422_is_not_treated_as_a_version_gap(monkeypatch, tmp_path):
    """A malformed payload must still fail loudly and retry normally.

    Blanket "422 -> drop fields and resend" would turn every validation error
    into a silent second attempt with less evidence attached.

    DRIVEN, not merely asserted on the predicate. This test used to build a
    stub, two monkeypatches and a tmp_path and then never flush a spool or look
    at what was posted — only the pure predicate ran, while the setup read as
    coverage for a dispatcher path it never reached.
    """
    calls: list = []

    def picky(endpoint, api_key, body):
        calls.append(json.loads(json.dumps(body)))
        return _Response(422, text='{"detail":"prompt_hash is not hex"}')

    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post", staticmethod(picky))
    monkeypatch.setattr(dispatch, "_no_provenance", {})
    path = str(tmp_path / "spool.sqlite3")
    _enqueue(path, "https://picky.example.test/v1/logs/batch", _row(True, 1))

    dispatch._DISPATCHER._flush_spool({path})

    assert len(calls) == 1, "an unrelated 422 must not trigger a second attempt"
    assert _has_provenance(calls[0]), "provenance was stripped for an unrelated 422"
    assert not dispatch._no_provenance, "latched on an unrelated 422"
    assert not _receipts(path), "a rejected batch must not be acked"
    assert _spooled(path) == 1, "a rejected batch must stay spooled for retry"


def test_the_rejection_predicate_is_narrow():
    """The predicate itself, kept beside the path that consumes it."""
    assert dispatch._rejects_unsupported_fields(
        _Response(422, text='{"detail":"prompt_hash is not hex"}')) is False
    assert dispatch._rejects_unsupported_fields(
        _Response(422, text='{"detail":"event_metadata contains unsupported fields"}')) is True
    assert dispatch._rejects_unsupported_fields(_Response(202)) is False


# -- 3b: the latch expires ---------------------------------------------------
def test_the_no_provenance_latch_expires(monkeypatch):
    """A dispatcher thread lives as long as its process.

    A worker that met an old backend once during a rollout would otherwise
    strip provenance for its entire lifetime — with the backend upgraded
    minutes later — which is the very outcome the "deliberately not persisted"
    comment claimed to avoid.

    ⚠ KEYED BY (ENDPOINT, RUNG) SINCE S13, and expiring per rung. A backend can
    stop refusing the typed tag without dragging a provenance latch along, and
    an endpoint refusing one key set must not be recorded as refusing both.
    """
    monkeypatch.setattr(dispatch, "_no_provenance", {})
    endpoint = "https://rolling.example.test/v1/logs/batch"
    rung = "ruleset_provenance_stripped"

    dispatch._no_provenance[(endpoint, rung)] = time.time()
    assert dispatch._latched_rungs(endpoint) == (rung,)

    dispatch._no_provenance[(endpoint, rung)] = (
        time.time() - dispatch.PROVENANCE_RETRY_AFTER - 1)
    assert dispatch._latched_rungs(endpoint) == ()
    assert (endpoint, rung) not in dispatch._no_provenance, \
        "the stale entry was not cleared"


def test_the_latch_expires_one_rung_at_a_time(monkeypatch):
    """The rungs are independent, including in how they age out.

    Sharing one expiry would mean a typed-tag rejection re-arming a provenance
    latch every time it fired — the shared-latch defect wearing a clock.
    """
    monkeypatch.setattr(dispatch, "_no_provenance", {})
    endpoint = "https://mixed.example.test/v1/logs/batch"
    dispatch._no_provenance[(endpoint, "policy_tag_raw_stripped")] = time.time()
    dispatch._no_provenance[(endpoint, "ruleset_provenance_stripped")] = (
        time.time() - dispatch.PROVENANCE_RETRY_AFTER - 1)

    assert dispatch._latched_rungs(endpoint) == ("policy_tag_raw_stripped",)


def test_an_unmarked_endpoint_is_never_skipped(monkeypatch):
    """CONTROL. "Expires" must not have become "always re-probe"."""
    monkeypatch.setattr(dispatch, "_no_provenance", {})
    assert dispatch._latched_rungs("https://fresh.example.test") == ()


def test_after_expiry_provenance_is_actually_sent_again(monkeypatch, tmp_path):
    """End to end: the window closing restores provenance on the wire."""
    seen: list = []

    def modern(endpoint, api_key, body):
        seen.append(json.loads(json.dumps(body)))
        return _Response(202, payload=_ack(body))

    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post", staticmethod(modern))
    endpoint = "https://upgraded.example.test/v1/logs/batch"
    monkeypatch.setattr(dispatch, "_no_provenance",
                        {(endpoint, "ruleset_provenance_stripped"):
                         time.time() - dispatch.PROVENANCE_RETRY_AFTER - 1})
    path = str(tmp_path / "spool.sqlite3")
    _enqueue(path, endpoint, _row(True, 1))

    dispatch._DISPATCHER._flush_spool({path})
    assert seen and _has_provenance(seen[0]), \
        "the endpoint stayed latched after its window closed"


def test_strip_reports_whether_it_actually_removed_anything():
    """The bound on "retry once". If nothing was stripped, the resend would be
    byte-identical to the request that just failed, so it must not happen."""
    assert dispatch._strip_provenance([{"event_metadata": {"policy_rules": []}}]) is False
    assert dispatch._strip_provenance([{}]) is False
    assert dispatch._strip_provenance([{"event_metadata": None}]) is False
    body = [{"event_metadata": {"ruleset_version": "x", "policy_rules": []}}]
    assert dispatch._strip_provenance(body) is True
    assert body == [{"event_metadata": {"policy_rules": []}}]


# ── a registry failure must never cost the event ─────────────────────────────
def test_a_broken_registry_still_captures_the_event(monkeypatch, tmp_path):
    """THE DEFECT: provenance sat inside log_interaction's blanket
    `except Exception`, so a registry that could not answer discarded the WHOLE
    guarded event. Measured before the fix: with CURRENT_VERSION="2099.01.1" the
    prompt was still blocked and ZERO events were captured — a blocked prompt
    with no evidence, which is the one outcome an audit product may never
    produce.

    Provenance is an ENRICHMENT of the record; it must never be able to cost
    the record.
    """
    from foxy_audit import FoxyPolicyBlocked

    captured = _capture(monkeypatch)
    monkeypatch.setattr(ruleset, "CURRENT_VERSION", "2099.01.1")
    monkeypatch.setattr(ruleset, "_current_hash", None)

    @_client(tmp_path).audit(policy="hipaa", mode="block")
    def ask(prompt: str) -> str:
        return "resp"

    with pytest.raises(FoxyPolicyBlocked):
        ask(PHI)

    assert len(captured) == 1, "a broken registry swallowed the audit event"
    metadata = captured[0]["event_metadata"]
    assert metadata["policy_rules"], "the evidence itself must survive intact"
    assert metadata["decision"] == "blocked"
    assert not any(key in metadata for key in ruleset.PROVENANCE_KEYS)


def test_provenance_never_raises_whatever_is_wrong_with_the_registry(monkeypatch):
    """The promise is on the function, so every call site inherits it."""
    def explode():
        raise RuntimeError("registry on fire")

    monkeypatch.setattr(ruleset, "current_hash", explode)
    assert ruleset.provenance() == {}


def test_a_healthy_registry_still_stamps_it(monkeypatch, tmp_path):
    """CONTROL for the two above. "Never raises" must not become "never works"."""
    from foxy_audit import FoxyPolicyBlocked

    captured = _capture(monkeypatch)

    @_client(tmp_path).audit(policy="hipaa", mode="block")
    def ask(prompt: str) -> str:
        return "resp"

    with pytest.raises(FoxyPolicyBlocked):
        ask(PHI)
    assert captured[0]["event_metadata"]["ruleset_version"] == ruleset.CURRENT_VERSION


# ── the degrade marker is per ROW, and the endpoint latch is earned ──────────
def _enqueue(path, endpoint, *payloads):
    """Put several events in the spool by hand, so ONE flush sees ONE batch.

    Driving this through the decorator does not work: the background dispatcher
    flushes between the two calls, so each event lands in a batch of its own and
    every per-batch-vs-per-row distinction is invisible. Measured — two
    mutations (a batch-wide degrade marker, and _rungs_in always returning
    True) both survived a version of this test that used the decorator.
    """
    from foxy_audit.spool import EventSpool
    spool = EventSpool(path)
    for payload in payloads:
        spool.enqueue(endpoint, "foxy_sk_test", payload)
    return spool


def _row(with_provenance: bool, seq: int) -> dict:
    payload = {
        "event_id": f"00000000-0000-4000-8000-{seq:012d}",
        "client_id": "c" * 32, "client_seq": seq,
        "event_type": "blocked" if with_provenance else "interaction",
        "commitment_alg": "hmac-sha256",
        "prompt_hash": "a" * 64, "response_hash": "b" * 64,
        "token_count": 3, "policy_tag": "hipaa", "pii_signals": [],
    }
    if with_provenance:
        payload["event_metadata"] = dict(
            {"decision": "blocked", "blocked_reason": "phi",
             "policy_rules": ["phi.ssn_pattern"]},
            **ruleset.provenance())
    else:
        # A clean row still carries metadata — provider/model is the ordinary
        # observe payload. Giving it NONE would make `_rungs_in` exit at
        # its isinstance guard, so the "does this row carry provenance?" branch
        # would never actually run for the clean row and a mutation of it could
        # not be observed. Measured: with an empty clean row, breaking that
        # check was invisible.
        payload["event_metadata"] = {"provider": "openai", "model": "gpt-4o"}
    return payload


def test_only_the_rows_that_carried_provenance_are_marked(monkeypatch, tmp_path):
    """`spool.ack` writes ONE receipt to every row it is handed, so a batch-wide
    flag stamped `foxy_degraded` onto clean rows that never carried provenance.
    A marker that appears on rows it cannot be true of means nothing.

    Both rows are put in ONE batch on purpose — see `_enqueue`.
    """
    seen: list = []
    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post",
                        staticmethod(_old_backend(seen)))
    monkeypatch.setattr(dispatch, "_no_provenance", {})
    path = str(tmp_path / "spool.sqlite3")
    endpoint = "https://old.example.test/v1/logs/batch"
    _enqueue(path, endpoint, _row(False, 1), _row(True, 2))

    dispatch._DISPATCHER._flush_spool({path})

    receipts = _receipts(path)
    assert len(receipts) == 2, receipts
    marked = [r for r in receipts if r.get("foxy_degraded")]
    assert len(marked) == 1,         f"expected exactly the provenance-bearing row to be marked, got {receipts}"


def test_a_batch_of_only_clean_rows_is_never_marked(monkeypatch, tmp_path):
    """CONTROL. Nothing was stripped, so nothing may claim it was."""
    seen: list = []
    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post",
                        staticmethod(_old_backend(seen)))
    monkeypatch.setattr(dispatch, "_no_provenance", {})
    path = str(tmp_path / "spool.sqlite3")
    _enqueue(path, "https://old.example.test/v1/logs/batch",
             _row(False, 1), _row(False, 2))

    dispatch._DISPATCHER._flush_spool({path})
    assert not any(r.get("foxy_degraded") for r in _receipts(path))


def test_the_endpoint_latch_is_only_set_when_stripping_actually_helped(monkeypatch, tmp_path):
    """"unsupported fields" is the validator's message for ANY unknown key.

    A backend rejecting something else entirely — one older than `policy_rules`,
    say — must not permanently disable provenance for the process while the real
    offender goes untouched and the batch keeps failing anyway.
    """
    def always_refuses(endpoint, api_key, body):
        return _Response(422, text='{"detail":"event_metadata contains unsupported fields"}')

    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post", staticmethod(always_refuses))
    monkeypatch.setattr(dispatch, "_no_provenance", {})
    path = str(tmp_path / "spool.sqlite3")
    _enqueue(path, "https://ancient.example.test/v1/logs/batch", _row(True, 1))

    dispatch._DISPATCHER._flush_spool({path})

    assert not dispatch._no_provenance,         "latched on a rejection that stripping did not fix"
    assert not _receipts(path), "an unaccepted batch must stay spooled, not be acked"


def test_a_non_dict_202_body_is_no_acknowledgement_and_keeps_the_batch(monkeypatch, tmp_path):
    """A valid-JSON but non-object 202, a proxy answering `"accepted"` or `[]`, is not the backend's answer.

    #414 REVERSES 9cbe743 HERE, ON PURPOSE. That commit stopped `dict(response)`
    raising on such a body and re-queuing the batch by recording the reply as
    "accepted": the rows were deleted and a receipt said they had arrived,
    though nothing showed the backend ever saw them. Since iris-b13 only a reply
    whose receipts name an event delivers it, so each of these keeps the batch,
    writes no receipt, and says why on the row. Sending again is safe: the
    backend answers a known event_id with its original receipt, "duplicate".
    Still exercised on the DEGRADED path, where `dict(response)` runs, so the
    check provably comes before it.
    """
    for index, body in enumerate(("accepted", [], 7)):
        def proxy(endpoint, api_key, payload, _b=body):
            for event in payload:
                metadata = event.get("event_metadata") or {}
                if any(k in metadata for k in ruleset.PROVENANCE_KEYS):
                    return _Response(
                        422,
                        text='{"detail":"event_metadata contains unsupported fields"}')
            return _Response(202, payload=_b)

        monkeypatch.setattr(dispatch.AsyncDispatcher, "_post", staticmethod(proxy))
        monkeypatch.setattr(dispatch, "_no_provenance", {})
        path = str(tmp_path / f"spool-{index}.sqlite3")
        _enqueue(path, "https://proxy.example.test/v1/logs/batch", _row(True, 1))

        dispatch._DISPATCHER._flush_spool({path})

        assert not _receipts(path), f"a 202 with body {body!r} was acked"
        assert _spooled(path) == 1, f"the batch was dropped for {body!r}"
        import sqlite3
        conn = sqlite3.connect(path)
        try:
            (error,) = conn.execute("SELECT last_error FROM spool_events").fetchone()
        finally:
            conn.close()
        assert "NotAcknowledged" in error and "not with the Foxy backend's acknowledgement" in error, error


def _spooled(path):
    import sqlite3
    conn = sqlite3.connect(path)
    try:
        return conn.execute("SELECT COUNT(*) FROM spool_events").fetchone()[0]
    finally:
        conn.close()


# -- the provenance keys are RESERVED ----------------------------------------
def test_caller_supplied_provenance_never_reaches_the_ledger(monkeypatch, tmp_path):
    """These two keys must mean "the SDK computed this" on EVERY path.

    The threat model is COLLISION, not forgery: the SDK runs in the customer's
    own process, so a determined customer can always misdescribe their own
    trail. But a customer who happens to use `ruleset_version` in their own
    metadata would silently overwrite the real one, and nothing downstream
    could tell the difference.
    """
    captured = _capture(monkeypatch)
    client = _client(tmp_path)

    # The plain-metadata path: no decision, no rules.
    client.log_interaction("p", "r", "hipaa", None,
                           metadata={"ruleset_version": "9999.99.9",
                                     "ruleset_hash": "f" * 64,
                                     "request_id": "keep-me"})
    metadata = as_1_19_0(captured[-1])["event_metadata"]
    assert metadata == {"request_id": "keep-me"}, metadata

    # The guarded path, where provenance is also being set.
    client.log_interaction("p", "r", "hipaa", None,
                           decision="blocked", policy_rules=["phi.ssn_pattern"],
                           metadata={"ruleset_version": "9999.99.9",
                                     "request_id": "keep-me"})
    metadata = captured[-1]["event_metadata"]
    assert metadata["ruleset_version"] == ruleset.CURRENT_VERSION
    assert metadata["request_id"] == "keep-me", "an unrelated key was dropped"


def test_a_caller_value_cannot_survive_a_degraded_registry(monkeypatch, tmp_path):
    """The nastiest ordering: provenance() returns {} and the caller's value
    would otherwise be left standing on the guarded path, looking computed."""
    captured = _capture(monkeypatch)
    monkeypatch.setattr(ruleset, "CURRENT_VERSION", "2099.01.1")
    monkeypatch.setattr(ruleset, "_current_hash", None)
    monkeypatch.setattr(ruleset, "_warned_unavailable", False)

    _client(tmp_path).log_interaction(
        "p", "r", "hipaa", None, decision="blocked",
        policy_rules=["phi.ssn_pattern"],
        metadata={"ruleset_version": "9999.99.9"})

    metadata = captured[-1]["event_metadata"]
    assert "ruleset_version" not in metadata, metadata
    assert metadata["policy_rules"], "the evidence itself must survive"


def test_the_reserved_drop_is_warned_once(monkeypatch, tmp_path, caplog):
    """Silently discarding a key someone deliberately passed has its own
    failure mode — they would look for their value and not find it. Once per
    process per key, because this sits in the hot path of every call."""
    import logging
    from foxy_audit import client as client_module

    monkeypatch.setattr(client_module, "_warned_reserved", set())
    _capture(monkeypatch)
    client = _client(tmp_path)

    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        for _ in range(5):
            client.log_interaction("p", "r", "hipaa", None,
                                   metadata={"ruleset_version": "9999.99.9"})

    reserved = [r for r in caplog.records if "RESERVED" in r.getMessage()]
    assert len(reserved) == 1, [r.getMessage() for r in reserved]
    assert "ruleset_version" in reserved[0].getMessage()


def test_metadata_without_reserved_keys_is_untouched(monkeypatch, tmp_path):
    """CONTROL. "Reserve two keys" must not have become "rewrite metadata"."""
    captured = _capture(monkeypatch)
    original = {"request_id": "r1", "provider": "openai", "model": "gpt-4o"}
    _client(tmp_path).log_interaction("p", "r", "hipaa", None,
                                      metadata=dict(original))
    assert as_1_19_0(captured[-1])["event_metadata"] == original


# -- 3c: a broken registry must not flood the log ----------------------------
def test_a_broken_registry_warns_once_not_per_event(monkeypatch, caplog):
    """current_hash() only caches on SUCCESS, so a broken build reaches the
    failure path on every guarded event. A warning per event is one a customer
    learns to filter, which is worse than one printed once — the same reasoning
    as policy.py's _warned_tags."""
    import logging

    monkeypatch.setattr(ruleset, "CURRENT_VERSION", "2099.01.1")
    monkeypatch.setattr(ruleset, "_current_hash", None)
    monkeypatch.setattr(ruleset, "_warned_unavailable", False)

    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        for _ in range(20):
            assert ruleset.provenance() == {}

    unavailable = [r for r in caplog.records
                   if "provenance unavailable" in r.getMessage()]
    assert len(unavailable) == 1, len(unavailable)


def test_a_healthy_registry_warns_not_at_all(monkeypatch, caplog):
    """CONTROL for the dedupe: "once" must not be reached on the happy path."""
    import logging

    monkeypatch.setattr(ruleset, "_warned_unavailable", False)
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        for _ in range(5):
            assert ruleset.provenance()["ruleset_version"] == ruleset.CURRENT_VERSION
    assert not [r for r in caplog.records if "provenance unavailable" in r.getMessage()]
