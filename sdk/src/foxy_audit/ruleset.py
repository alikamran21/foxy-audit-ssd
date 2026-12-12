"""Frozen, versioned rule definitions — the provenance behind a `policy_rules` id.

A blocked row already records WHICH rule fired, hash-chained so nobody can
change it afterwards. It did not record WHAT THAT RULE WAS, so an auditor could
not establish what ``injection.ignore_previous`` meant on the day it matched and
the proof chain ended at "Foxy says so". This module closes that.

THE REGISTRY IS FROZEN, NOT CURRENT
-----------------------------------
``rulesets/`` holds one module per published version, each a plain dict literal
that is written once and NEVER EDITED. A registry that only held "the current
rules" would make every historical row unverifiable the moment someone touched a
regex — the exact failure this phase exists to prevent, arriving one release
later. Replaying the version named in a row therefore means importing that
frozen module, not re-reading today's code.

:func:`describe_live` re-derives the same structure from the modules actually
loaded. It exists for exactly one purpose: to be compared against the frozen
entry, so editing a rule WITHOUT minting a version fails loudly (see
:func:`drift`, and the guard in ``tests/test_ruleset.py``). At runtime the SDK
emits the FROZEN hash, never a recomputed one — a build that has drifted should
be caught by a red test, not paper over itself by silently emitting a hash for
rules nobody published.

THE DEFINITION IS IMMUTABLE. THE FILE IS NOT.
---------------------------------------------
Said precisely, because "NEVER EDIT" above is a file-level sentence and the rule
it stands for is narrower:

* IMMUTABLE, once a version is published: ``DEFINITION`` — every byte that
  reaches :func:`hash_of`. Change any of it and rows already naming that version
  claim rules that were never theirs. There is no exception, however small and
  however obviously a fix; a rule change mints the NEXT version.
* CORRECTABLE, at any time: the module's PROSE — docstrings and comments. They
  reach no hash, so no row's meaning moves when they change.

That asymmetry is deliberate, not a loophole. A published module's prose can
turn out to be WRONG — it can cite the release a defect was fixed in and be
overtaken by events, as this registry's own 2026.08.3 was — and a file-level
freeze would require the wheel to carry a false sentence forever, in a module
whose entire job is to be trustworthy. The digest is what customers' rows depend
on, and it is exactly what stays fixed.

⚠ THE CONSEQUENCE, STATED SO NOBODY REPORTS IT AS TAMPERING: after a prose
correction, the copy of a frozen module inside an already-published wheel is not
byte-identical to the copy in this repository. That is expected and provable —
both hash to the same pinned digest, ``drift()`` is None for both, and
``introspect.explain`` verifies the DEFINITION, which is why its result field is
called what it is and says "definition" rather than "ruleset". A prose edit that
moved a digest would not be a prose edit; the pinned-digest test is what tells
the two apart.

WHAT THE HASH COVERS, AND WHY
-----------------------------
Everything that determines WHICH RULE IDS CAN APPEAR on a row, and nothing else:

* the prompt-side injection and secret rules — id, coarse signal label, and the
  regex SOURCE TEXT plus its flags. Source text rather than the compiled object
  because a compiled pattern has no stable serialisation; flags because
  ``re.IGNORECASE`` changes what matches as surely as the pattern does.
* the derived VIEWS the injection rules run against, IN ORDER, each transform's
  name AND THE DATA IT RAN WITH. From 2026.08.5 a rule is no longer matched
  only against the literal prompt (:mod:`normalise`), so "which pattern" stops
  being the whole answer to "what would have matched": the same five patterns
  over a zero-width-stripped copy find things they do not find over the
  original. Recording the transform NAMES without their data would be SDK #224
  one layer up — the issuer table outside the hash, in a new coat — and
  recording a DIGEST of the data would tell an auditor the data had changed
  without letting an old row replay under the old data. So the data is recorded
  IN FULL. It is a handful of literals per transform.
* the response-side (OWASP LLM05) families, which emit ids into the very same
  ``policy_rules`` field, plus ``CARRY_CHARS`` — the streaming window is a real
  bound on what a scan can detect.
* the built-in PII/PHI detectors, since ``phi.*`` / ``pii.*`` ids come from them.
* the policy map, aliases and baseline: which families run under which tag.
* the reason table AND its priority ORDER.

Ordering is treated with deliberate asymmetry. Rules are stored as a SORTED
mapping because ``evaluate`` collects every match and returns
``sorted(set(...))`` — reordering the rule tuples cannot change any output, so
including their order would mint spurious versions for inert edits. But
``_REASON_PRIORITY`` IS order-sensitive — it picks the single dominant
``blocked_reason`` — so it is hashed as an ordered list.

NOT covered, and said out loud rather than quietly omitted: optional Presidio
signals. They are namespaced ``presidio:*``, come from an external model whose
version we neither pin nor control, and are absent unless the ``pii`` extra is
installed. Folding them in would make the "version" differ per installation,
which is the opposite of a version. The definition records that boundary in its
own ``presidio_signals`` field so the exclusion travels with the evidence.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re

log = logging.getLogger("foxy_audit")

#: Bumped by hand when the rules change. Date-based rather than semver: this
#: numbers a body of RULES, not an API, and "which rules were live in August
#: 2026" is the question an auditor actually asks.
CURRENT_VERSION = "2026.11.1"

_SCHEMA = "foxy-ruleset-v1"


def _flags(regex) -> list[str]:
    """The compile flags that affect matching, as stable names.

    Only the flags a rule here could plausibly carry are named. UNICODE is
    excluded deliberately: it is implicit for ``str`` patterns in Python 3, so
    including it would record a constant.
    """
    names = []
    for flag, name in ((re.IGNORECASE, "IGNORECASE"), (re.MULTILINE, "MULTILINE"),
                       (re.DOTALL, "DOTALL"), (re.VERBOSE, "VERBOSE"),
                       (re.ASCII, "ASCII")):
        if regex.flags & flag:
            names.append(name)
    return names


def _rules(entries) -> dict:
    """``(id, signal, regex)`` triples -> a sorted {id: {...}} mapping."""
    return {rule_id: {"signal": signal,
                      "pattern": regex.pattern,
                      "flags": _flags(regex)}
            for rule_id, signal, regex in sorted(entries)}


def describe_live() -> dict:
    """Re-derive the ruleset structure from the modules currently loaded.

    Compared against the frozen entry to detect an unversioned edit. It is NOT
    what goes on the wire — see the module docstring.
    """
    from . import (health_ids, health_terms, injection_model, issuer_ranges, normalise, pii, policy,
                   response_policy)
    terms = health_terms.current()

    return {
        "schema": _SCHEMA,
        "prompt_rules": {
            "injection": _rules(policy._INJECTION_RULES),
            "secret": _rules(policy._SECRET_RULES),
        },
        # ⚠ A TOP-LEVEL KEY, NOT AN ENTRY UNDER prompt_rules.injection —
        # `introspect.replay` compiles every entry there as a regex. Added in
        # 2026.09.2: the local statistical classifier, recorded by its model
        # name, the DIGEST of its weights (the validator-table precedent), and
        # its spec and thresholds IN FULL, so a row replays under exactly the
        # numbers that ran. `optional` names the off-switch, the way
        # `presidio_signals` names that boundary: the evidence carries it.
        "prompt_classifier": injection_model.describe(),
        # ⚠ WHAT THE PATTERNS ARE MATCHED AGAINST, not only what they are.
        # Added in 2026.08.5. Its absence in 2026.08.1 through .4 is the honest
        # record that those versions matched the literal prompt and nothing
        # else — `introspect.replay` reads the absence exactly that way, so an
        # old row keeps replaying against the raw text alone.
        "prompt_views": normalise.describe(),
        # 2026.11.1 · L64 rework 3 (RW15) and rework 4 (RW19, RW20, RW22), and L65 (D1): what every check reads in a
        # prompt that is not one string (every key and string value, an object unwrapped at every level), the
        # separator between every two strings and between the prompt and the reply, and the checks that read it
        # (`checks`: the injection patterns, the classifier and the secret rules as well as the personal-data
        # detectors). Its absence before 2026.11.1 is the record that those versions read the canonical JSON;
        # `introspect.replay` reads a structured prompt by it, for every family. Recorded as it is, from the one
        # constant (L65 rework 1, RW4).
        "personal_text": dict(policy.PERSONAL_RULE),
        "response_rules": {
            "always": _rules(response_policy._ALWAYS),
            "personal_by_policy": dict(sorted(response_policy._POLICY_PERSONAL.items())),
            "carry_chars": response_policy.CARRY_CHARS,
            # Coverage ids reach `policy_rules` like any other id, so a row can
            # name `response_scan.unreadable` — and until 2026.08.2 the version
            # it named contained no entry explaining it. They are INFORMATIONAL
            # (they never block and never become a decision), but they are a
            # claim about the QUALITY OF THE EVIDENCE — "this shape could not be
            # read" — which is the last thing that should be unresolvable.
            "coverage": {rule_id: {"signal": signal, "coverage": coverage,
                                   "informational": True}
                         for coverage, (rule_id, signal)
                         in sorted(response_policy._COVERAGE_RULES.items())},
        },
        "pii_detectors": {
            "email": {"pattern": pii._EMAIL_RE.pattern, "flags": _flags(pii._EMAIL_RE)},
            "ssn_pattern": {"pattern": pii._SSN_RE.pattern, "flags": _flags(pii._SSN_RE)},
            # ⚠ THE PHONE HAS A VALIDATOR TOO, AND OMITTING IT BROKE THE HASH'S
            # WHOLE CLAIM. `_is_phone_number` rejects an all-zero run, and while
            # that was unrecorded `introspect.replay` reported `phi.phone` for
            # "call 0000000000 now" where the live SDK reported nothing — two
            # builds with the SAME ruleset hash emitting different rule ids. A
            # hash that does not identify behaviour is worse than no hash.
            "phone": {"pattern": pii._PHONE_RE.pattern,
                      "flags": _flags(pii._PHONE_RE),
                      "validator": "not-all-zero"},
            "ip_address": {"pattern": pii._IPV4_RE.pattern, "flags": _flags(pii._IPV4_RE)},
            "credit_card": {"pattern": pii._CARD_CANDIDATE_RE.pattern,
                            "flags": _flags(pii._CARD_CANDIDATE_RE),
                            # NAMED, not just "luhn". From 2026.08.3 the card
                            # gate is Luhn PLUS "is not one repeated digit"
                            # (pii._is_card_number) — without which
                            # `2222222222222222` and friends read as cards. The
                            # OTHER half of the rule, "no PAN starts with 0",
                            # lives in the pattern's leading `[1-9]` and is
                            # therefore already recorded above.
                            #
                            # A row stamped 2026.08.1/.2 records "luhn" and must
                            # keep replaying under the plain checksum, so this
                            # gets its own name rather than redefining the old
                            # one underneath those rows.
                            #
                            # ⚠ AND A THIRD NAME IN 2026.08.4. The gate now ALSO
                            # requires an assigned issuer prefix — see
                            # issuer_ranges — which cut Luhn-passing build-id
                            # false positives from 10.08% to 3.10% with no
                            # change to PAN recall on the obligation corpus.
                            # A NEW NAME, not a third redefinition: 2026.08.3
                            # rows recorded "luhn+distinct" and it still means
                            # Luhn plus not-one-repeated-digit, exactly what it
                            # meant on the day they were written.
                            #
                            # ⚠ AND A FOURTH NAME AT 2026.09.1 (SDK #219). The
                            # same gate, ALSO tried from each separator boundary
                            # inside the candidate, leftmost first, so a stray
                            # separated digit in front of a PAN no longer hides
                            # it (pii._pan_start). A new name because a
                            # 2026.08.5 row recorded "luhn+iin+distinct" and
                            # must keep replaying whole-run only — with the
                            # stray digit still hiding the card, which is what
                            # its rules did on the day it was written.
                            # ⚠ AND A FIFTH NAME AT 2026.09.3 (SDK #225). The
                            # gate now asks a question no prefix can answer —
                            # is this a LENGTH that network issues at? — and
                            # rejects a candidate whose surrounding token is a
                            # UUID. It binds to a SECOND table, ISSUERS_2,
                            # which carries RuPay's 60/6521/6522/81/82/508 and
                            # every network's lengths; ASSIGNED_IINS is
                            # byte-identical and the four names above still
                            # bind to it. Measured on the same corpora:
                            # build-id false positives 621 -> 126 of 20 000,
                            # random UUIDs 4 -> 0, the PAN set unchanged at
                            # 540 of 540, synthesised RuPay PANs 2 of 6 -> 6
                            # of 6. A new name, not a redefinition: a 2026.09.1
                            # row keeps replaying with no length rule and no
                            # UUID test, which is what its rules did.
                            "validator": "luhn+iin2+length+distinct+suffix+nouuid",
                            # ⚠ AND THE VALIDATOR'S DATA, NOT ONLY ITS NAME.
                            # `luhn+iin+distinct` consults an issuer table that
                            # lives in code. Recording only the name left that
                            # table OUTSIDE the hash: adding one prefix flipped
                            # replay() from no match to phi.credit_card while
                            # this digest and drift() both stayed put — SDK #220
                            # one layer down, in the one detector 1.11.0
                            # changes. The digest is over the FLAT PREFIX SET,
                            # so a presentation-only regrouping mints nothing.
                            # See issuer_ranges.TABLE_DIGEST.
                            # ⚠ THE NEW TABLE'S DIGEST, FOR THE NEW NAME. It
                            # covers the [prefix, lengths] pairs — the things
                            # that decide an answer — so editing a length moves
                            # the ruleset hash exactly as editing a prefix
                            # does. TABLE_DIGEST (the old one) is unchanged and
                            # is what the 2026.08.4 through 2026.09.2 frozen
                            # definitions still record.
                            "validator_data_sha256": issuer_ranges.TABLE_DIGEST_2},
            # 2026.11.1 · L64, health data. Three detectors, each recorded with everything that decides a verdict.
            # `health_id`: every format's pattern (ONE group: the value, which is what is redacted), its flags and
            # its validator by NAME (`health_ids.VALIDATORS`, each name meaning the same forever, as the card
            # validators do). `outranks` is R2: a span a health format claims is never also one of these labels,
            # read from `pii.HEALTH_OUTRANKS`, the one list of passes `_regex_labels` masks (L64 rework 2, RW11).
            "health_id": {
                "formats": {name: {"pattern": entry["pattern"], "flags": list(entry["flags"]),
                                   "value_group": 1, "validator": entry["validator"]}
                            for name, entry in sorted(health_ids.FORMATS.items())},
                "outranks": sorted(pii.HEALTH_OUTRANKS)},
            "date_of_birth": {"pattern": health_ids.DATE_OF_BIRTH["pattern"],
                              "flags": list(health_ids.DATE_OF_BIRTH["flags"]), "value_group": 1,
                              "validator": health_ids.DATE_OF_BIRTH["validator"],
                              "outranks": sorted(pii.HEALTH_OUTRANKS)},
            # `health_info`: the word list by NAME and DIGEST (the classifier-weights precedent: the terms are
            # data in a frozen module, not copied into every definition), how text is cut into tokens and folded,
            # the identifier labels one of which must be on the same side, and the [pii] extra's identifier
            # entities by name (their output stays outside this hash, as `presidio_signals` says). `identifiers`
            # (L64 rework 3, RW16): the list reads the side with those identifiers' spans masked. `encoded_runs` (L65,
            # D2): and with every encoded run masked, by its characters, its least length and the classes it holds.
            "health_info": {"terms": terms.NAME, "terms_sha256": terms.TERMS_SHA256,
                            "tokens": health_terms.TOKEN_RE.pattern, "fold": health_terms.FOLD,
                            "acronyms": health_terms.ACRONYM_CASE,
                            "requires_any_of": sorted(pii.IDENTIFIER_LABELS),
                            "presidio_identifiers": sorted(pii.PRESIDIO_IDENTIFIERS),
                            "scope": pii.HEALTH_INFO_SCOPE, "identifiers": pii.HEALTH_INFO_IDENTIFIERS,
                            "encoded_runs": pii.encoded_rule()},
        },
        "policy_map": {
            "baseline": sorted(policy._BASELINE_CHECKS),
            "extra": {tag: sorted(families)
                      for tag, families in sorted(policy._POLICY_EXTRA.items())},
            "aliases": dict(sorted(policy._POLICY_ALIASES.items())),
        },
        "reason": {
            "labels": dict(sorted(policy._REASON_LABEL.items())),
            # ORDERED: this one decides the single dominant blocked_reason.
            "priority": list(policy._REASON_PRIORITY),
        },
        "presidio_signals": (
            "namespaced presidio:* — optional external model, NOT covered by "
            "this hash or this version"),
    }


def explained_ids(definition: dict) -> set:
    """Every ``policy_rules`` id this definition can account for.

    Some ids are stored directly (``injection.*``, ``response_markup.*``,
    ``response_scan.*``); the personal-data ones are COMPOSED at emit time as
    ``<prefix>.<label>`` — ``phi.ssn_pattern``, ``response_pii.email`` — from a
    prefix in the policy map and a label from the detector set. So they are
    composed here the same way rather than stored twice, which keeps one source
    of truth for what a version explains.
    """
    ids: set = set()
    for family in definition.get("prompt_rules", {}).values():
        ids |= set(family)
    classifier = definition.get("prompt_classifier")
    if classifier:
        ids.add(classifier["rule_id"])
    response = definition.get("response_rules", {})
    ids |= set(response.get("always", {}))
    ids |= set(response.get("coverage", {}))

    labels = set(definition.get("pii_detectors", {}))
    prefixes = {"phi", "pii"} | set(response.get("personal_by_policy", {}).values())
    for prefix in prefixes:
        ids |= {f"{prefix}.{label}" for label in labels}
    return ids


def live_rule_ids() -> set:
    """Every id the LIVE code can put in ``policy_rules``, gathered from the
    modules rather than typed out.

    Derived, deliberately. A hand-written list of families would have to be
    remembered at exactly the moment someone is thinking about something else —
    which is how the coverage family came to be emitted for three releases
    without ever being described. Walking every ``*_RULES`` table means the
    NEXT family added is included here the day it exists, and fails the
    resolvability guard until someone decides what it means.
    """
    from . import policy, response_policy

    ids: set = set()
    for module in (policy, response_policy):
        for name in dir(module):
            if not name.endswith("_RULES"):
                continue
            table = getattr(module, name)
            if isinstance(table, dict):
                # {coverage: (rule_id, signal)} — the coverage table's shape.
                ids.update(entry[0] for entry in table.values()
                           if isinstance(entry, tuple) and entry)
            elif isinstance(table, tuple):
                # (rule_id, signal, regex) triples — and the classifier's
                # (rule_id, signal, model-name) triple, found the same way.
                ids.update(entry[0] for entry in table
                           if isinstance(entry, tuple) and entry)

    labels = set(describe_live()["pii_detectors"])
    prefixes = {"phi", "pii"} | set(response_policy._POLICY_PERSONAL.values())
    for prefix in prefixes:
        ids |= {f"{prefix}.{label}" for label in labels}
    return ids


def hash_of(definition: dict) -> str:
    """SHA-256 over canonical JSON.

    Byte-identical in form to the backend's ``policy_snapshot_hash`` — same
    ``sort_keys``/``separators``/``ensure_ascii`` — so any independent verifier
    reimplementing either one gets the other for free.
    """
    canonical = json.dumps(definition, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def load(version: str) -> dict:
    """The FROZEN definition published under ``version``.

    Raises ``KeyError`` for a version this build does not carry — which is the
    honest answer. An SDK asked to explain a row minted by a newer release
    cannot, and saying so beats replaying the wrong rules.
    """
    from . import rulesets
    return rulesets.get(version)


def known_versions() -> tuple[str, ...]:
    from . import rulesets
    return rulesets.versions()


def drift() -> str | None:
    """``None`` when the live code matches :data:`CURRENT_VERSION`, else why not.

    This is the "someone edited a regex without bumping" detector. It returns a
    message rather than raising so the caller decides how loud to be — the test
    suite fails on it; the runtime does not, because a customer's process is the
    wrong place to discover a release-hygiene problem.
    """
    frozen = load(CURRENT_VERSION)
    live = describe_live()
    if hash_of(live) == hash_of(frozen):
        return None
    return (
        f"live rules no longer match frozen ruleset {CURRENT_VERSION!r}\n"
        f"  frozen: {hash_of(frozen)}\n"
        f"  live:   {hash_of(live)}\n"
        f"A published ruleset is IMMUTABLE: rows already in customers' chains "
        f"name it. Do not edit "
        f"rulesets/{CURRENT_VERSION.replace('.', '_')}.py. Mint a NEW version: "
        f"write the output of describe_live() to a new frozen module and point "
        f"CURRENT_VERSION at it."
    )


_current_hash: str | None = None
#: Whether the "provenance unavailable" warning has already been emitted.
_warned_unavailable = False


def current_hash() -> str:
    """The hash a guarded row carries: the FROZEN entry's, never a live recompute.

    Cached after the first call. Computed lazily rather than at import for a
    practical reason — it is what lets a brand-new version be generated by a
    script that imports this module before its frozen counterpart exists.
    """
    global _current_hash
    if _current_hash is None:
        _current_hash = hash_of(load(CURRENT_VERSION))
    return _current_hash


def __getattr__(name: str):
    # PEP 562: `ruleset.CURRENT_HASH` still reads as a constant to callers while
    # staying lazy underneath.
    if name == "CURRENT_HASH":
        return current_hash()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def provenance() -> dict:
    """The two ``event_metadata`` keys a guarded row carries — or ``{}``.

    NEVER RAISES, and that is a correctness requirement rather than politeness.
    This is called while assembling a guarded event, inside ``log_interaction``'s
    blanket ``except Exception``. A registry that could not answer — a
    ``CURRENT_VERSION`` pointing at a module this build does not carry, a
    half-applied upgrade, a corrupted install — therefore used to discard THE
    WHOLE EVENT: measured, with ``CURRENT_VERSION = "2099.01.1"`` a prompt was
    still blocked and zero events were captured. A blocked prompt with no
    evidence is the one outcome an audit product may never produce.

    Provenance is an ENRICHMENT of the record. It must never be able to cost the
    record. Degrading to "no provenance" loses a nicety; raising loses the
    evidence, which is the thing itself.

    The failure is logged rather than swallowed silently, and ``drift()`` plus
    the test suite still catch a broken registry loudly at the time it is
    introduced — this is the last line of defence, not the first.
    """
    global _warned_unavailable
    try:
        return {"ruleset_version": CURRENT_VERSION, "ruleset_hash": current_hash()}
    except Exception as exc:                 # noqa: BLE001 — type name only
        # ONCE per process. current_hash() only caches on success, so a broken
        # build reaches this on EVERY guarded event — and a warning printed per
        # event is one a customer learns to filter, which is worse than one
        # printed once. Same reasoning, and the same shape, as policy.py's
        # _warned_tags.
        if not _warned_unavailable:
            _warned_unavailable = True
            log.warning(
                "foxy-audit: ruleset provenance unavailable (%s); events are being "
                "recorded WITHOUT it. The audit trail is intact: the rule ids on "
                "these rows simply do not name their ruleset. This is reported "
                "once per process.", type(exc).__name__)
        return {}


#: The keys :mod:`dispatch` strips when a backend rejects them (see its
#: degrade path). Named here so the two modules cannot disagree about the set.
PROVENANCE_KEYS = ("ruleset_version", "ruleset_hash")

__all__ = ["CURRENT_HASH", "CURRENT_VERSION", "PROVENANCE_KEYS", "describe_live",
           "drift", "hash_of", "known_versions", "load", "provenance"]
