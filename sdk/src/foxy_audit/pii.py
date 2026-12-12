"""Client-side PII detection (Phase 5 · 5J).

Runs in the SDK — the ONLY place that ever sees raw prompt/response text (the
backend receives hashes + signals only). A lightweight, dependency-free layer
runs ALWAYS; Microsoft Presidio (deep NLP: names, locations, dates; it has no
recogniser for medical record numbers, #465) is used ONLY when the optional
extra is installed (`pip install foxy-audit[pii]`), so the base SDK stays tiny.
Detection emits SIGNAL LABELS (never the raw values), which ride along in the
audit metadata for the judge to weigh.

Since ruleset 2026.11.1 (L64) the always-on layer also finds HEALTH DATA:
``health_id`` (a health identifier in a published format with its check digit,
behind an anchor word unless the format stands alone; `health_ids`),
``date_of_birth`` (a real date behind an anchor word such as "DOB"), and
``health_info`` (a term from the frozen word list, `health_terms`, beside an
identifier label on the SAME side of the call). A medical word alone is not
flagged: that is how the US rule defines protected health information, and
flagging every medical question would seal each one as a breach. English only;
measured, not guaranteed.
"""

from __future__ import annotations

import bisect
import functools
import logging
import re

from . import health_ids, health_terms, issuer_ranges
from .issuer_ranges import starts_with_assigned_iin

# A phone or card number is a STANDALONE TOKEN, not a fragment of a longer one.
#
# The old lookarounds — ``(?<!\d)`` / ``(?!\d)`` — excluded an adjacent DIGIT but
# not an adjacent LETTER or HYPHEN, so a 10–13 digit run sitting inside an
# alphanumeric identifier read as personal data. Measured on 1.8.0:
#
#   * ``sk-ABCDEF0123456789ABCDEFGH``          -> ['phone']
#   * ``550e8400-e29b-41d4-a716-446655440000`` -> ['phone']  (a bare UUID)
#   * 20 000 real SHA-256 digests -> 15.3% 'phone', 0.45% 'credit_card'
#   * 20 000 random UUIDs         -> 2.8% flagged
#
# Under ``hipaa``/``gdpr`` in ``mode="block"`` every one of those REFUSED A
# LEGITIMATE PROMPT before the model call — the guard over-blocking on an API
# key, a request id or a commit sha.
#
# The fix tightens the LOOKAROUNDS and nothing else. No UUID/hex/base64
# exclusion: each would be a new rule that can itself be wrong, and what was
# actually wrong here is that a token boundary was defined as "not a digit" when
# identifiers are made of letters and hyphens too.
#
# THE TWO DETECTORS NEED DIFFERENT BOUNDARIES, and treating them as one cost a
# fifth of the real card shapes. They are separated here, each with the
# measurement that decides it.
#
# PHONE excludes an adjacent hyphen as well as a letter, because the bare UUID
# that motivated this — ``550e8400-e29b-41d4-a716-446655440000`` — carries a
# 12-digit run BETWEEN HYPHENS, and the optional country-code prefix absorbs it.
# Letters alone do not kill it. THE COST: a phone glued directly to a hyphen with
# no separating space (``Tel-4155550134``) is no longer detected. Every shape the
# old regex accepted in a DELIMITED context still matches — 56 448 generated
# phone shapes across 21 surrounding contexts, zero lost.
#
# CARD excludes an adjacent LETTER ONLY. Excluding the hyphen too deleted a fifth
# of the real PAN shapes (``card-4111111111111111``), and what it appeared to be
# defending against belongs in the pattern and the validator instead.
#
# ⚠ THIS BOUNDARY LOST REAL PANs IN THREE CONSECUTIVE ROUNDS — hyphen-glued ones,
# then differently, then ``ref 0 4111111111111111``. The recurrence, not any one
# loss, is the defect: each round assembled its corpus AFTER choosing the rule,
# so each round's corpus could only confirm that round's choice.
#
# THE FIX IS PROCEDURAL AND IT LIVES IN tests/fixtures/identifier_corpora.py:
# one checked-in obligation set carrying BOTH directions — REAL_PANS and
# REAL_PHONES with their surrounding contexts, beside the false-positive
# populations — which every future change to either detector is measured against
# before the rule is chosen. Do not measure a new boundary any other way.
#
# Measured on that set — 540 PAN shapes, and the false-positive populations at
# their checked-in sizes (sha256 20 000, random UUID 20 000, ZERO-HEAVY 10 057,
# its strict subset 6 057, hyphenated ids 20 000). All five rows are one
# measurement against the CURRENT corpora, so the columns are comparable:
#
#   card variant           PANs    sha256  rand uuid  ZERO-HEAVY  strict   hyph
#   1.8.0                 504/540      90       33        2849    2457    2016
#   letters+hyphen (S8)   432/540       0        0         407     407       0
#   letters only  (S8b)   504/540       0        5        2623    2457    2016
#   [1-9] lead + luhn     504/540       0        5           2       0    2016
#   + assigned IIN (S10)  504/540       0        4           0       0     621
#   + suffix (2026.09.1)  540/540       0        4           0       0     621
#   + RuPay/len/no-UUID   540/540       0        0           0       0     126
#
# Every row from the second to the fifth detects the IDENTICAL SET of PAN shapes
# 1.8.0 did — asserted as a set difference in both directions, not as a
# matching count — while the false-positive columns fall. The sixth row is the
# first to widen recall: the 36 shapes every earlier row missed are the stray
# leading digit of SDK #219 (``item 1 <PAN>``, ``line 12 <PAN>``), and the
# suffix gate reaches them without moving any other column.
#
# THE LAST ROW (2026.09.3, SDK #225) IS THE FIRST THAT COULD HAVE LOST ONE, and
# it did not: same 540 of 540, asserted as a SET in both directions. It adds a
# question the earlier rows never asked — IS THIS A LENGTH THAT NETWORK ISSUES
# AT? — which is what lets RuPay's 60, 81, 82 and 508 be admitted as prefixes
# without the build-id column rising. A bare prefix flip was measured first and
# went the other way, 621 -> 681 of 20 000; with the lengths it is 621 -> 126,
# because the 13-15 digit ids sharing those prefixes are not lengths any
# network issues. Random UUIDs reach 0 for the first time, and the zero-heavy
# column stays at 0 only because of the UUID-shape rejection in
# :func:`_accepts_card` — with the lengths alone the named survivor
# ``00000000-0000-0819-8108-420735282737`` becomes a card (81, 16 digits,
# Luhn) and that column goes 0 -> 1.
#
# ⚠ AND TWO OF THESE COLUMNS WERE TRUE AND USELESS FOR ONE REVIEW CYCLE, WHICH
# IS WORTH MORE THAN THE COLUMNS. Every number above survived the #225 merge
# gate unchanged while the gate found two real defects underneath them:
#
#   * the UUID rejection anchored on the maximal ``[0-9A-Fa-f-]`` run AROUND the
#     candidate, so ``build-<uuid>`` — the literal shape of ``HYPHENATED_IDS`` —
#     switched it off and became a NEW false positive. "Random UUIDs 0" was
#     measured on a population where every UUID stands alone.
#   * the length lookup asked only the LONGEST matching prefix's network, so
#     RuPay's ``6521`` (16) narrowed Discover's ``65`` (16-19) and made
#     ``65210000000000009`` undetectable — a real card lost by a WIDENING
#     release, on a corpus that contains no 17-digit ``6521`` shape.
#
# Neither moved a single column here, because neither shape was in any of these
# populations. That is the file-header rule about corpora proving only what they
# contain, arriving as a bill. The fixes are pinned by ``UUIDS_IN_CONTEXT``
# (12 of 40 020 under the old rule, 0 of 40 020 now) and
# ``OVERLAPPING_PREFIX_LENGTHS`` (12 of 12 decided correctly, both directions in
# one list) — new populations with their own bounds, never widenings of the ones
# above, whose historical pairs have to stay re-derivable.
#
# ON THE WIDENED CORPUS (``PAN_SHAPES_2``, the six network test PANs plus six
# SYNTHESISED RuPay PANs, 1 080 shapes): 1 080 of 1 080 detected, where the
# 2026.09.1 gate detects 720 of 1 080 — the 360 it misses are the four RuPay
# ranges outside Discover's ``65``, in three groupings and thirty contexts
# each. Stated as its own pair because the widened corpus is a NEW population:
# the rows above are all one measurement against the SIX-PAN corpus and stay
# comparable to each other.
#
# ⚠ THAT 720 WAS 900 IN THE FIRST DRAFT OF THIS PARAGRAPH — arithmetic done in
# my head (four ranges times thirty contexts) with the three groupings
# forgotten. Nothing about the sentence looked wrong; ``test_stated_figures``
# refused it because no measurement produced the pair. It is the same class of
# defect the file's header describes, caught by the machinery built for it.
#
# ⚠ TWO OF THESE ROWS HAVE AN UNMEASURABLE COST. The first four differ only in
# what a REGEX BOUNDARY admits, so the corpus can see everything they change.
# The IIN gate rejects by ISSUER, and the corpus is built from mainstream test
# cards which all carry valid IINs by construction — so it can show the
# 1 395 false positives removed and CANNOT show a regional or private-label
# issuer outside the table, which would now be missed. Stated again beside the
# table in :func:`_is_card_number`, and in the README and changelog.
#
# The LENGTH rule has the same shape of blind spot and a smaller one: nine
# networks are named now, RuPay among them, so the class of missed card is a
# private-label or regional issuer outside those nine — or a network issuing at
# a length the table does not list. Every length came from a SECONDARY source
# (see :mod:`foxy_audit.issuer_ranges` for which, what was attempted, and what
# is TBD), and a length that is too narrow REJECTS a real card, so where the
# source gives a range the table takes the whole range. The synthesised RuPay
# PANs prove the ranges are reachable; they cannot prove the lengths are
# complete, and no corpus assembled from documentation could.
#
# THE CARD COST, STATED RATHER THAN HIDDEN: a PAN glued directly to a LETTER
# (``4111111111111111x``) is not detected — 1.8.0 did not detect it either — and
# 4 random UUIDs in 20 000 plus 0 of 10 057 zero-heavy ids still read as
# ``credit_card`` (1.8.0: 33 in 20 000 and 2 849 in 10 057). Those residues are
# 16-digit, 8-distinct-digit Luhn-passing runs carrying a real issuer prefix,
# which no content-free rule separates from a PAN.
_PHONE_BEFORE = r"(?<![0-9A-Za-z\-])"
_PHONE_AFTER = r"(?![0-9A-Za-z\-])"
_CARD_BEFORE = r"(?<![0-9A-Za-z])"
_CARD_AFTER = r"(?![0-9A-Za-z])"

#: The email detector's SPECIFICATION — published unchanged in every ruleset
#: definition (`ruleset.py`), and still what "an email" means here. It is NOT RUN
#: (#441): it has no nested quantifier and is still quadratic, because `re` tries a
#: match from every position inside a long run of word characters and each try
#: scans to the end of the run before failing. 20 000 characters took 2.9 s and
#: doubling the input quadrupled it. `EMAIL` below answers for it in linear time,
#: and `sdk/tests/test_email_scanner.py` proves the two find the same matches.
_EMAIL_RE = re.compile(r"[\w.\-]+@[\w\-]+\.\w+")
_EMAIL_LOCAL_RUN = re.compile(r"[\w.\-]+")
_EMAIL_DOMAIN_RUN = re.compile(r"[\w\-]+")
_EMAIL_WORD_RUN = re.compile(r"\w+")


def email_spans(text: str):
    r"""The (start, end) of every match `_EMAIL_RE.finditer` would return, in order, in linear time.

    WHY ONLY TWO KINDS OF START CAN MATCH. From any start inside a run of
    local-part characters (`[\w.\-]`), `[\w.\-]+` runs to the END of that run and
    must then see `@` — `@` is not in the class, and backtracking to a shorter run
    leaves a class character, never `@`, next. The domain `[\w\-]+\.\w+` is the same:
    `.` is not in `[\w\-]`, so its greedy run must be followed by `.`, and then by at
    least one `\w`, taken greedily. Each part is ONE character class (so no helper
    pattern here can itself go quadratic, however it is used).
    So every start inside one run succeeds or fails TOGETHER, with the same end. The
    regex's leftmost match is therefore at the first candidate: the scan position
    itself when it sits inside a run (after a previous match that ended mid-run), or
    else the start of the next run. Each run is scanned once, so the whole text is.
    """
    pos, n = 0, len(text)
    while pos < n:
        run = _EMAIL_LOCAL_RUN.search(text, pos)
        if run is None:
            return
        start, end = run.span()
        if end < n and text[end] == "@":
            label = _EMAIL_DOMAIN_RUN.match(text, end + 1)
            if label is not None and label.end() < n and text[label.end()] == ".":
                tld = _EMAIL_WORD_RUN.match(text, label.end() + 1)
                if tld is not None:
                    yield start, tld.end()
                    pos = tld.end()
                    continue
        pos = end                      # no start inside this run can match


class _EmailMatch:
    """The part of `re.Match` the detector, the redactor and `introspect.replay` use."""
    __slots__ = ("string", "_span")

    def __init__(self, string: str, span: tuple):
        self.string, self._span = string, span

    def span(self, group: int = 0) -> tuple:
        return self._span

    def start(self, group: int = 0) -> int:
        return self._span[0]

    def end(self, group: int = 0) -> int:
        return self._span[1]

    def group(self, group: int = 0) -> str:
        return self.string[self._span[0]:self._span[1]]


class _LinearEmail:
    """`_EMAIL_RE`'s answers from `email_spans`: `.search`, `.finditer`, `.sub` and `.pattern` / `.flags`,
    the surface its callers use. `.sub` inserts a string replacement literally — the one it is given,
    `[REDACTED:email]`, has no backslash for `re` to expand — or calls a function with each match."""
    pattern = _EMAIL_RE.pattern
    flags = _EMAIL_RE.flags

    def finditer(self, text: str):
        return (_EmailMatch(text, span) for span in email_spans(text))

    def search(self, text: str):
        return next(self.finditer(text), None)

    def sub(self, repl, text: str) -> str:
        out, last = [], 0
        for m in self.finditer(text):
            out.append(text[last:m.start()])
            out.append(repl(m) if callable(repl) else repl)
            last = m.end()
        out.append(text[last:])
        return "".join(out)


#: The email detector every caller uses. See `_EMAIL_RE`.
EMAIL = _LinearEmail()
_SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_PHONE_RE = re.compile(
    _PHONE_BEFORE + r"(?:\+?\d{1,3}[ .\-]?)?\(?\d{3}\)?[ .\-]?\d{3}[ .\-]?\d{4}"
    + _PHONE_AFTER)
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
# The card candidate carried the IDENTICAL lookarounds, and 0.45% of real
# SHA-256 digests cleared Luhn on a run inside them. Fixing only the phone would
# have left the same over-block firing under a different label — but it needs the
# LETTER boundary only, for the reasons measured above.
#
# ``\d(?:[ \-]?\d){12,18}`` rather than ``(?:\d[ \-]?){13,19}``: same 13–19
# digits, but a separator can only appear BETWEEN two digits. The old shape let
# the final ``[ \-]?`` swallow the character AFTER the number, so
# ``redact("6011111111111117- ok")`` returned ``"[REDACTED:credit_card] ok"``
# with the customer's hyphen gone. The space half of that was fixed by accident
# in 1.9.0 (the new lookahead forced a backtrack); this fixes the whole class on
# purpose.
# ⚠ ``[1-9]`` LEADS, AND THAT IS WHERE THE IIN RULE BELONGS. Applying "no PAN
# starts with 0" to the whole separator-chained candidate meant a stray zero in
# front was swept in and killed the finding: ``ref 0 4111111111111111`` lost the
# PAN entirely, all 18 shapes across six issuers. The rule is about the PAN's OWN
# first digit, so it is enforced where the candidate STARTS — and the match then
# begins at the ``4``, past the noise, exactly as it did in 1.8.0.
#
# It also subsumes what the validator used to do: a candidate cannot begin with 0
# at all, so nil UUIDs and zero-padded counters produce no candidate rather than
# a rejected one.
_CARD_CANDIDATE_RE = re.compile(
    _CARD_BEFORE + r"[1-9](?:[ \-]?\d){12,18}" + _CARD_AFTER)


def _is_uniform(digits: str) -> bool:
    """A run of ONE repeated digit — ``1111111111111``, ``0000000000``."""
    return len(set(digits)) == 1


def _is_phone_number(digits: str) -> bool:
    """The phone detector's one structural test: ALL ZEROS is not a number.

    ⚠ THIS WAS BRIEFLY ``not _is_uniform(digits)``, AND THAT DROPPED REAL
    NUMBERS. ``888-888-8888``, ``(888) 888-8888`` and ``+7 777 777 7777`` are all
    dialable — ``+7 777`` is a live mobile prefix — and a uniform-digit rule
    refused every one of them. Measured on the shapes built from GENUINELY
    DIALABLE repeated-digit numbers: 60 of 60 lost — all of them. (An earlier
    figure of "96 of 168" counted reserved 555/111/222 numbers as real; the
    decision was right, the number was inflated. See identifier_corpora.py.)

    The phone rule has no checksum, so any delimited 10-13 digit run is
    phone-shaped; that is correct, and is why ``4155550134`` is caught. The only
    run that is never a number in any plan is all zeros, which is the placeholder
    a developer types. So the test is exactly that and nothing wider.

    Measured on the checked-in obligation set: all 168 phone shapes kept — the
    identical SET 1.8.0 detected — all-zero runs rejected, non-zero uniform
    runs kept.
    """
    return set(digits) != {"0"}


def _is_card_number(digits: str) -> bool:
    """Luhn, PLUS the two structural facts Luhn alone does not know.

    ⚠ LUHN ACCEPTS RUBBISH. ``_luhn_ok("0000000000000000")`` is True, and the
    card candidate can chain across a UUID's hyphens (``[ \\-]?`` is a separator,
    so ``0000-0000-0000-0000`` is one 16-digit run). Together those made A NIL
    UUID — one of the most common placeholder values in software — report
    ``credit_card``:

        "patient record 00000000-0000-0000-0000-000000000000 not found"

    Under ``hipaa`` that fires ``phi.credit_card``: it blocks the prompt, mangles
    it under redact, and under OBSERVE it lands in ``pii_signals``, where one
    label makes the backend's deterministic verdict a BREACH. ``response_policy``
    shares this detector, so a response echoing a nil UUID did it too.

    The three extra tests are structural facts about card numbers, not tuning:

    * **No PAN starts with 0.** ISO/IEC 7812 assigns major industry identifier 0
      to ISO/TC 68; no payment network issues from it. This one lives in the
      PATTERN's leading ``[1-9]``, not here — see :data:`_CARD_CANDIDATE_RE` for
      why applying it to the assembled digit string lost real PANs.
    * **No PAN is one repeated digit.** ``2222…``, ``4444…``, ``6666…`` and
      ``8888…`` pass Luhn at some lengths and are not card numbers.
    * **A PAN BEGINS WITH AN ASSIGNED ISSUER.** The leading digits are an IIN
      handed out under ISO/IEC 7812, and the assignments are public. See
      :mod:`foxy_audit.issuer_ranges`, which holds the table as a table.

    ⚠ THE THIRD ONE IS NOT FREE, AND THE HONEST STATEMENT OF ITS COST IS THIS.
    Measured on the checked-in obligation corpora, it cut Luhn-passing build-id
    false positives from 2 016 of 20 000 (10.08%) to 621 (3.10%), took zero-heavy
    ids from 2 to 0, and changed PAN recall by NOTHING — the same 504 of 540
    shapes, the same 36 missed — until the suffix gate of 2026.09.1 reached
    those 36 (SDK #219, :func:`_pan_start`). But "no recall cost" is true
    ON THIS CORPUS and unproven in general: ``PAN_SHAPES`` is built from mainstream test
    cards (4111…, 5500…, 6011…, 3782…) which all carry valid IINs BY
    CONSTRUCTION. A regional or private-label issuer outside the table would now
    be missed, and this corpus cannot see that. It is not hypothetical: RuPay's
    60, 81, 82 and 508 ranges are outside the table today, so those cards are a
    known false negative — see :mod:`foxy_audit.issuer_ranges` for why, and for
    the two RuPay ranges that ARE covered. #219 is the standing reminder that a
    corpus only disproves what it contains.

    Kept SEPARATE from :func:`_luhn_ok` on purpose. That function stays the plain
    checksum because ``introspect.replay`` reimplements it to replay rows written
    under rulesets 2026.08.1 and 2026.08.2, whose frozen definitions record
    ``"validator": "luhn"`` and must keep meaning exactly that. For the same
    reason this function's new behaviour took a NEW validator name —
    ``luhn+iin+distinct``, ruleset 2026.08.4 — rather than redefining
    ``luhn+distinct``, which 2026.08.3 rows recorded and must keep meaning what
    it meant on the day they were written.
    """
    return (not _is_uniform(digits)
            and starts_with_assigned_iin(digits)
            and _luhn_ok(digits))


def _is_card_number_2(digits: str) -> bool:
    """The 2026.09.3 gate: the 2026.08.4 facts, plus the length a network issues.

    ⚠ A SECOND FUNCTION, NOT AN EDIT TO :func:`_is_card_number`. That one is the
    body of the published validator names ``luhn+iin+distinct`` and
    ``luhn+iin+distinct+suffix``; rows in customers' chains record them, and
    ``introspect.replay`` calls them to replay those rows. Redefining it would
    re-date what every one of those rows means. So the new behaviour is a new
    function behind a new name, exactly as 2026.08.4 was to 2026.08.3.

    What it adds is one question the prefix could not answer: **is this a length
    that network issues at?** A card number is not only "starts like a card" —
    every network issues at fixed lengths (RuPay 16, Amex 15, Mastercard 16,
    Visa 13, 16 and 19, the rest ranges), and a 13-15 digit run starting ``81``
    is not a short RuPay card, it is not a card.

    That is what pays for RuPay. Adding 60, 81, 82 and 508 to a prefix-only
    table raised Luhn-passing build ids from 621 to 681 of 20 000 — measured,
    and exactly what :mod:`foxy_audit.issuer_ranges`'s old paragraph predicted.
    With the length rule the same prefixes take that column to 126, because the
    ids sharing them are 13-15 digits. Six of six synthesised RuPay PANs are
    detected where two were.

    ⚠ AND THE LENGTHS ARE ONLY AS GOOD AS THEIR SOURCE, which is stated in
    :mod:`foxy_audit.issuer_ranges` row by row and is SECONDARY for every
    network. A length that is too narrow rejects a real card — the worst
    outcome this detector has — so no row was narrowed for tidiness and every
    range is taken whole. A network issuing at a length not listed there is a
    missed card, and that is the same class of limit as a private-label issuer
    outside the nine: stated, not hidden.
    """
    # ⚠ issuer_ranges.length_allowed, NOT a lookup written out again here. This
    # function used to resolve the issuer with `issuer_for` and read that one
    # network's lengths — a second copy of the very rule `introspect` calls, and
    # the copy that made `6521…` at 17-19 digits undetectable by reading RuPay's
    # (16,) instead of Discover's 16-19. `replay` reached the fixed rule and the
    # SDK reached the broken one, which is the disagreement
    # test_REPLAY_AGREES_WITH_THE_LIVE_SDK exists to catch. One gate, one call.
    return (not _is_uniform(digits)
            and issuer_ranges.length_allowed(digits)
            and _luhn_ok(digits))


#: An 8-4-4-4-12 hex run — a UUID as every library writes one — WHEREVER IT
#: SITS, bounded only by "not more hex on either end".
#:
#: ⚠ THIS USED TO ANCHOR ON THE MAXIMAL ``[0-9A-Fa-f-]`` RUN AROUND THE
#: CANDIDATE, AND ONE HYPHEN DEFEATED IT. ``build-00000000-0000-0819-8108-
#: 420735282737`` — the exact shape of the population this rule exists for,
#: since ``HYPHENATED_IDS`` is ``build-%d-rc1`` — has a maximal hex-and-hyphen
#: run of ``d-00000000-…`` once the ``d`` of ``build`` is swept in, which is not
#: an 8-4-4-4-12 match, so the whole rule silently stopped applying and the
#: candidate came back as a card. "Random UUIDs 4 -> 0" was true only when the
#: UUID had whitespace in front of it.
#:
#: The boundary is a hex-character lookaround rather than a word boundary,
#: because a hyphen is exactly what a UUID is full of: ``build-`` must be
#: allowed to precede one, while ``deadbeef00000000-0000-…`` must NOT be read as
#: a UUID starting eight characters in.
_UUID_RE = re.compile(
    r"(?<![0-9A-Fa-f])"
    r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
    r"(?![0-9A-Fa-f])")


def _uuid_spans(text: str) -> tuple:
    """Every UUID-shaped span in ``text``, ascending, non-overlapping.

    ⚠ COMPUTED ONCE PER TEXT, NOT ONCE PER CANDIDATE. The first version rescanned
    the whole prompt inside the per-candidate test, which is quadratic on a path
    that runs SYNCHRONOUSLY before the customer's model call: measured at 0.14 s
    for a 248 KB prompt before this rule and 4.59 s after it, a 33x regression
    on the one thing that must not become a tax. ``finditer`` returns spans in
    order and they cannot overlap, so membership is a bisect rather than a scan.
    """
    return tuple(m.span() for m in _UUID_RE.finditer(text))


def _inside_a_uuid(match: "re.Match[str]", spans: tuple = None) -> bool:
    """Is this card candidate part of a UUID?

    ⚠ NOT NAMED ``_is_*``, AND THAT IS DELIBERATE. ``test_215_the_drift_table_
    covers_every_gate_the_module_has`` enumerates every ``_is_*`` predicate and
    requires a row of DIGIT inputs it rejects; this one takes a match and asks
    about the text AROUND it, so a row in that table could not be written for
    it and a name that demanded one would be a false entry.

    ⚠ IT NEEDS THE CONTEXT, WHICH IS WHY IT TAKES THE MATCH. The candidate
    inside ``00000000-0000-0819-8108-420735282737`` is ``8108-420735282737`` —
    16 digits, Luhn-valid, and from 2026.09.3 carrying RuPay's ``81``. Nothing
    about the candidate ALONE says it came out of a UUID; only the text it sits
    in does. The rule is: if a UUID-shaped run CONTAINS the candidate, the
    candidate is not a card, at any offset inside it and whatever is glued to
    the UUID's ends.

    ``spans`` is :func:`_uuid_spans` for ``match.string``, passed by callers
    that loop over many candidates in one text. Omitted, it is computed — the
    correct answer either way, which is what keeps the one-shot callers honest.

    A UUID is a 128-bit identifier, not an account number. No PAN context in the
    obligation corpus is UUID-shaped — measured: the rule costs zero of the
    1 080 shapes in ``PAN_SHAPES_2``, asserted as a set — and it is what keeps
    the zero-heavy column at 0 once RuPay's ``81`` is admitted, and what takes
    random UUIDs from 4 of 20 000 to 0.
    """
    spans = _uuid_spans(match.string) if spans is None else spans
    if not spans:
        return False
    start, end = match.start(), match.end()
    # The last span that begins at or before the candidate is the only one that
    # can contain it, since spans are ordered and disjoint.
    index = bisect.bisect_right(spans, (start, len(match.string) + 1)) - 1
    return index >= 0 and spans[index][0] <= start and end <= spans[index][1]


def _pan_start(candidate: str) -> int | None:
    """#219 · where the PAN begins inside a card candidate, or ``None``.

    The candidate pattern treats a space or hyphen as an internal separator, so a
    stray digit in front of a card number chains into the same run:
    ``item 1 4111111111111111`` is one 17-digit candidate, which fails Luhn, and
    ``finditer`` never retries from the ``4``. 36 of the 540 obligation shapes —
    every ``item 1 <PAN>`` and ``line 12 <PAN>`` — were lost to exactly that,
    identically in 1.8.0 and every release since.

    So the gate is tried at the candidate's start and then at each digit that
    follows a SEPARATOR, leftmost first, and the first position from which the
    remaining digits satisfy :func:`_is_card_number` is where the PAN begins.
    Leftmost first means a candidate that passed before still passes at offset
    0 with the same span, so nothing 2026.08.5 detected moves; only candidates
    whose whole run failed can now succeed, past the noise. Separator boundaries
    only: the stray digit of #219 is a separated token, and letting the PAN
    start inside an unbroken digit run would turn every 16-digit build id whose
    tail happens to pass Luhn into a card — measured at 621 → 1 677 of 20 000
    hyphenated ids before this restriction, 621 → 621 with it. The remaining
    digits must number 13–19 and cannot begin with 0 — the IIN rule, applied to
    the PAN's OWN first digit as the pattern's ``[1-9]`` lead applies it to the
    run's.

    Returns a CHARACTER offset into ``candidate``. From 2026.09.3 the gate it
    applies is :func:`_is_card_number_2` and the validator this implements is
    ``luhn+iin2+length+distinct+suffix+nouuid``; it is reimplemented, name for
    name, in ``introspect.replay``, where the four older names keep their own
    bodies — a 2026.08.5 row still replays under ``luhn+iin+distinct``,
    whole-run only, and a 2026.09.1 row under the old table with no length rule
    and no UUID test, exactly as each was written.

    ⚠ THE UUID REJECTION IS NOT HERE, AND CANNOT BE. It needs the text around
    the candidate — see :func:`_inside_a_uuid` — so it is applied at the two
    places that have a match in hand, :func:`_accepts_card` and
    :func:`_card_redaction`, which are the only two doors into this function.
    """
    for offset, char in enumerate(candidate):
        if not char.isdigit() or char == "0":
            continue
        if offset and candidate[offset - 1] not in " -":
            continue
        digits = re.sub(r"\D", "", candidate[offset:])
        if len(digits) < 13:
            return None       # every later start is shorter still
        if len(digits) <= 19 and _is_card_number_2(digits):
            return offset
    return None


def _accepts_card(match: "re.Match[str]", spans: tuple = None) -> bool:
    """The live card gate over one candidate MATCH — see :func:`_pan_start`.

    ⚠ IT TAKES THE MATCH, NOT THE STRING, SINCE 2026.09.3. The UUID-shape
    rejection is a question about the text the candidate sits in, and a function
    handed ``m.group()`` cannot ask it. Both callers already had the match.
    """
    if _inside_a_uuid(match, spans):
        return False
    return _pan_start(match.group()) is not None


def _luhn_ok(digits: str) -> bool:
    """Standard Luhn checksum — separates real card numbers from any 13–19 digit run."""
    if not (13 <= len(digits) <= 19):
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:                       # double every second digit from the right
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _has_phone(text: str) -> bool:
    for m in _PHONE_RE.finditer(text):
        if _is_phone_number(re.sub(r"\D", "", m.group())):
            return True
    return False


def _has_card(text: str) -> bool:
    # The UUID spans are the same for every candidate in this text, so they are
    # computed once here — see _uuid_spans on what the per-candidate rescan cost.
    spans = _uuid_spans(text)
    for m in _CARD_CANDIDATE_RE.finditer(text):
        if _accepts_card(m, spans):
            return True
    return False


def _card_redactor(text: str):
    """The replacement callable for one text, with its UUID spans bound in.

    ``re.sub`` calls the replacement once per match and gives it nowhere to keep
    per-text work, so the work is closed over instead. Same answer as calling
    :func:`_card_redaction` directly; see :func:`_uuid_spans` for why it matters.
    """
    spans = _uuid_spans(text)

    def replace(match: "re.Match[str]") -> str:
        return _card_redaction(match, spans)
    return replace


def _card_redaction(match: "re.Match[str]", spans: tuple = None) -> str:
    """The replacement for one card candidate: the PAN and only the PAN.

    #219 · the accepted PAN may begin past a stray leading digit, and the
    customer's text before it — ``item 1 `` — is not a card number, so it stays.
    The prefix ends at the PAN's first digit, which follows a separator the
    pattern admitted between two digits.
    """
    text = match.group()
    # The same gate detection applies, through the same door — including the
    # UUID rejection, or redaction would rewrite a UUID that `detect_pii` had
    # just reported as clean. That drift is what `_REDACTIONS` exists to
    # prevent and what `test_215_REDACTION_agrees_with_DETECTION` measures.
    if _inside_a_uuid(match, spans):
        return text
    start = _pan_start(text)
    if start is None:
        return text
    return text[:start] + f"[REDACTED:{_CARD_LABEL}]"


# ── optional Presidio (deep NLP) — only if the [pii] extra is installed ───────
_PRESIDIO = None   # None = not tried yet, False = unavailable, else the engine
_log = logging.getLogger("foxy_audit")

#: #7 · WHAT HAPPENED TO THE DEEP LAYER, readable by anyone who asks. The memo
#: above is sticky by design (re-attempting a heavy import per call would be
#: worse) — the defect was that it was SILENT: a customer who installed
#: ``foxy-audit[pii]`` but lacked the spaCy model got regex-only detection with
#: no signal anywhere, and the ``pii_signals`` reaching the ledger were thinner
#: than they believed. ``state`` is one of ``not_tried`` / ``not_installed`` /
#: ``failed_to_load`` / ``available`` / ``degraded``; ``reason`` names the last
#: exception TYPE, never its text (a model path is a path); ``errors`` counts
#: ``analyze()`` failures since load.
#:
#: ``degraded`` IS RECOVERABLE. One ``analyze()`` failure used to flip the state
#: to unavailable for good while the engine kept working, so the doctor then
#: said "failed to load … regex only" about a layer that was grading every other
#: prompt. A failure is counted and named; the next successful call restores
#: ``available``.
_PRESIDIO_STATUS: dict = {"state": "not_tried", "reason": "", "errors": 0}


def deep_pii_status() -> dict:
    """The optional deep-NLP layer's state, for ``foxy doctor`` and callers."""
    return dict(_PRESIDIO_STATUS)


def _presidio_signals(text: str) -> list[str]:
    global _PRESIDIO
    if _PRESIDIO is None:
        # ⚠ EVERYTHING AT IMPORT AND CONSTRUCTION IS CAUGHT, AND LATCHED. A first
        # cut narrowed the import guard to ImportError, so an AttributeError or
        # TypeError from a pydantic/spaCy mismatch, an OSError from a missing
        # DLL, or a numpy ABI ValueError escaped through detect_pii ->
        # policy.evaluate -> the customer's decorated call, on EVERY prompt,
        # because _PRESIDIO stayed None and nothing ever latched. The optional
        # layer must never take the mandatory one down with it.
        try:
            from presidio_analyzer import AnalyzerEngine
        except ImportError as exc:
            # ⚠ WHICH import failed decides which of two things this is. The
            # extra simply not installed is the documented default — no
            # warning, but the state says so. An ImportError raised from INSIDE
            # presidio's dependency tree (a numpy ABI, a spaCy binary
            # mismatch) is a broken INSTALLED layer: the silent downgrade #7
            # exists to surface, so it is failed_to_load like any other
            # import-time failure. `exc.name` is the module the import
            # machinery could not find; only presidio_analyzer itself means
            # "not installed".
            if exc.name == "presidio_analyzer":
                _PRESIDIO = False
                _PRESIDIO_STATUS.update(state="not_installed", reason="ImportError")
                return []
            _PRESIDIO = False
            _PRESIDIO_STATUS.update(state="failed_to_load", reason=type(exc).__name__)
            _warn_failed_to_load(type(exc).__name__)
            return []
        except Exception as exc:             # a broken install → never retry
            _PRESIDIO = False
            _PRESIDIO_STATUS.update(state="failed_to_load", reason=type(exc).__name__)
            _warn_failed_to_load(type(exc).__name__)
            return []
        try:
            _PRESIDIO = AnalyzerEngine()
            _PRESIDIO_STATUS.update(state="available", reason="")
        except Exception as exc:             # model missing, broken install → never retry
            _PRESIDIO = False
            _PRESIDIO_STATUS.update(state="failed_to_load", reason=type(exc).__name__)
            _warn_failed_to_load(type(exc).__name__)
    if not _PRESIDIO:
        return []
    try:
        results = _PRESIDIO.analyze(text=text, language="en")
    except Exception as exc:
        # Counted and named, never latched: the engine loaded, one prompt
        # failed. Said once per stretch of failures — the warning fires on the
        # flip from available, and again only after a recovery.
        flipped = _PRESIDIO_STATUS["state"] == "available"
        _PRESIDIO_STATUS.update(state="degraded", reason=type(exc).__name__,
                                errors=_PRESIDIO_STATUS["errors"] + 1)
        if flipped:
            _log.warning("foxy-audit: deep PII detection (presidio) raised %s on a "
                         "prompt; that prompt was checked by the regex layer only. "
                         "The layer stays loaded and the next prompt is tried.",
                         type(exc).__name__)
        return []
    if _PRESIDIO_STATUS["state"] == "degraded":
        _PRESIDIO_STATUS.update(state="available", reason="")
    return [f"presidio:{r.entity_type.lower()}" for r in results if r.score >= 0.5]


def _warn_failed_to_load(reason: str) -> None:
    # ONCE, and naming the reason. This is the one that matters: the extra is
    # installed, so the customer believes the deep layer is running, and
    # everything downstream looks like it is.
    _log.warning("foxy-audit: deep PII detection (presidio) is installed but "
                 "failed to load (%s); PII detection runs on the regex layer only "
                 "for the life of this process. Names, locations and dates "
                 "will not be detected. `foxy doctor` reports this; a "
                 "missing spaCy model (en_core_web_lg) is the usual cause.", reason)


# Ordered so multi-digit spans (cards) are handled before the narrower patterns.
# Reuses the exact regexes above so redaction and detection never drift apart.
_REDACTIONS = (
    (_SSN_RE, "ssn"),
    (_PHONE_RE, "phone"),
    (EMAIL, "email"),
    (_IPV4_RE, "ip_address"),
)

#: The card label lives here rather than inline in :func:`redact` so
#: :data:`REDACTION_LABELS` can be DERIVED. A hand-written list would be the one
#: place someone forgets, and what depends on it is a security check — see
#: ``policy._MARKER_RE``.
_CARD_LABEL = "credit_card"

#: The health detectors' labels (L64). Their passes run FIRST in :func:`redact`, before the card and phone
#: passes, so a health identifier that is also phone-shaped is replaced as what it is.
_HEALTH_LABELS = ("health_id", "date_of_birth")

#: Every label :func:`redact` can put inside a ``[REDACTED:…]`` marker. ``health_info`` is not one: it has no span
#: of its own, and the identifier beside it is what redaction removes (plans/l64-health-data.md D2).
REDACTION_LABELS = _HEALTH_LABELS + tuple(label for _regex, label in _REDACTIONS) + (_CARD_LABEL,)

#: The labels HIPAA's Safe Harbor list covers (45 CFR 164.514(b)(2)(i), eCFR of 2026-11-12) that this layer finds.
#: A health term counts as ``health_info`` only on a side that also carries one of them (D2, O2): an e-mail, a
#: telephone or fax number, a social security number, an IP address, an account number as a card number, a health
#: identifier (record, plan and provider numbers, Safe Harbor's H, I and K) or a date of birth.
IDENTIFIER_LABELS = frozenset({"email", "ssn_pattern", "phone", "ip_address", "credit_card", "health_id",
                               "date_of_birth"})

#: With the optional [pii] extra, the Presidio entities that count as identifiers too (Amendment 1, Q4), by name.
#: LOCATION (which includes countries and states, which Safe Harbor keeps), DATE_TIME (any date or period, "last
#: week" included), NRP, CRYPTO and UUID are not identifiers here. Which entities Presidio emits depends on the
#: version installed; its output stays outside the ruleset hash, as it always has.
PRESIDIO_IDENTIFIERS = frozenset("presidio:" + entity for entity in (
    "person", "email_address", "phone_number", "us_ssn", "us_itin", "us_driver_license", "us_passport",
    "us_bank_number", "iban_code", "credit_card", "ip_address", "mac_address", "url", "medical_license",
    "uk_nhs", "us_mbi", "us_npi", "au_medicare", "us_health_insurance_member_id"))


def _health_spans(text: str) -> list:
    """Every validated health value in ``text``: ``(start, end, label)``, ascending. The VALUE's span, never the
    anchor's: that is what redaction replaces and what R2 keeps other labels off."""
    spans = []
    for name, entry in health_ids.FORMATS.items():
        valid = health_ids.VALIDATORS[entry["validator"]]
        for m in health_ids.COMPILED[name].finditer(text):
            if valid(m.group(1)):
                spans.append((m.start(1), m.end(1), "health_id"))
    valid = health_ids.VALIDATORS[health_ids.DATE_OF_BIRTH["validator"]]
    for m in health_ids.DOB_RE.finditer(text):
        if valid(m.group(1)):
            spans.append((m.start(1), m.end(1), "date_of_birth"))
    return sorted(set(spans))


#: What a claimed health value becomes before the card, SSN and phone passes read the text (L64 rework 1, RW1).
#: One character per character, so every offset stays the text's own; `~` is in no pattern and no separator class,
#: so it ends a candidate on either side exactly as the `[REDACTED:...]` marker does in :func:`redact`.
_HEALTH_MASK = "~"


def _masked(text: str, claimed) -> str:
    """``text`` with each claimed health value masked (RW1). Detection then reads what redaction reads after its
    health passes: a card or a phone beside a health value keeps its own label, and a span a health format claims is
    that label only (R2)."""
    if not claimed:
        return text
    out, last = [], 0
    for start, end, _label in sorted(claimed):
        start = max(start, last)
        if end <= start:
            continue
        out.append(text[last:start])
        out.append(_HEALTH_MASK * (end - start))
        last = end
    out.append(text[last:])
    return "".join(out)


def _value_redactor(valid, label: str):
    """The replacement for one anchored match: the value (group 1) becomes the marker, the anchor stays."""
    def replace(match: "re.Match[str]") -> str:
        if not valid(match.group(1)):
            return match.group(0)
        whole, base = match.group(0), match.start(0)
        return whole[:match.start(1) - base] + f"[REDACTED:{label}]" + whole[match.end(1) - base:]
    return replace


def _redact_health(text: str) -> str:
    for name, entry in health_ids.FORMATS.items():
        text = health_ids.COMPILED[name].sub(
            _value_redactor(health_ids.VALIDATORS[entry["validator"]], "health_id"), text)
    return health_ids.DOB_RE.sub(
        _value_redactor(health_ids.VALIDATORS[health_ids.DATE_OF_BIRTH["validator"]], "date_of_birth"), text)


def redact(text: str) -> str:
    """Replace detected PII spans with content-blind ``[REDACTED:<label>]`` markers.

    Runs entirely in-process on the host (like detection); the raw values never
    leave.

    ⚠ EVERY GATE DETECTION APPLIES IS APPLIED HERE TOO, through the SAME
    functions. Cards go through :func:`_is_card_number` and phones through
    :func:`_is_phone_number`, so redaction cannot rewrite a span detection would
    not have reported — which would hand the model a mangled prompt for a finding
    the ledger never recorded, and is the drift ``_REDACTIONS`` exists to prevent
    by reusing the same regexes.
    """
    def _sub_if(gate, label):
        def _sub(match: "re.Match[str]") -> str:
            digits = re.sub(r"\D", "", match.group())
            return f"[REDACTED:{label}]" if gate(digits) else match.group()
        return _sub

    # L64 · the health passes FIRST, so a phone-shaped health identifier is replaced as `health_id` and the card
    # and phone passes below never see it (R2: one span, one label; detect_pii applies the same rule).
    out = _redact_health(str(text))
    out = _CARD_CANDIDATE_RE.sub(_card_redactor(out), out)
    for regex, label in _REDACTIONS:
        if regex is _PHONE_RE:
            out = regex.sub(_sub_if(_is_phone_number, label), out)
        else:
            out = regex.sub(f"[REDACTED:{label}]", out)
    return out


#: R2 (L64): the identifier passes that read the text with the claimed health values masked, so a span a health
#: format claims is that label only, never also one of these. ONE constant (L64 rework 2, RW11): `_regex_labels`
#: masks exactly these passes and `ruleset.describe_live` records them as `outranks`, so a change to which passes
#: are masked moves the ruleset hash. All five (RW12): every pass reads what `redact` reads after its health markers.
HEALTH_OUTRANKS = ("credit_card", "phone", "ssn_pattern", "email", "ip_address")

#: How `health_info` judges a call (D2): the term and the identifier on the same side. Recorded as `scope`, which
#: the replay checks (L64 rework 2, RW10).
HEALTH_INFO_SCOPE = "per-side"

#: What stands between two strings read as one text, and between the prompt and the reply in :func:`detect_pii`
#: (L64 rework 4, RW20): a line break, so a string's first value still reads as the start of a line, then `~`, which
#: no identifier pattern, anchor gap or word run accepts (it is already the re-check's marker stand-in), then a line
#: break. So no match spans two strings or two sides, with two exceptions (L65 rework 1, RW3): `secret.private_key` runs
#: from its BEGIN line to its END line or, with none, to the end of the text, so in a message list it runs into the next
#: string; and the classifier scores the whole text. Recorded in the ruleset with `personal_text`. Measured: every
#: identifier value cut at every position into two strings gives exactly what its halves give alone.
STRING_SEPARATOR = "\n~\n"

#: What the word list reads on a side (L64 rework 3, RW16): the side with every identifier's span masked, so a word
#: inside an e-mail address, an IP address or a number (`asthma.clinic@example.org`) does not count. Recorded as
#: `identifiers`, which the replay checks.
HEALTH_INFO_IDENTIFIERS = "masked"

#: What the word list skips as encoded data (L65, D2; rework 2, RW8): a base64 block. A line is characters from
#: ENCODED_LINE_CHARS, standard base64's A-Z a-z 0-9 + / (rework 1, RW1: the pictures in prompts are standard base64,
#: data URIs and the providers' image fields). The block is one line of 128 or more characters, or two or more lines of
#: 64 or more joined by `\n` or `\r\n` (every line but the last at least 64 characters, ENCODED_LINE_MIN); a shorter
#: last line belongs to it only when at least two full lines come before it and it ends its line (a line break or the
#: end of the text after it), as a wrapped picture's last line does; the last line ends in at most two `=`
#: (ENCODED_PADDING_MAX). The block is at least 128 characters (ENCODED_BLOCK_MIN) and holds a capital, a small letter
#: and a digit somewhere in it (ENCODED_NEEDS). Such a block is masked before the list reads a side, as an
#: identifier's span is (RW16), so a wrapped picture is blanked whole: every line, the last included, and a line that
#: happens to hold no digit.
#:
#: Why: a picture sent as base64 is random letters cut by `+` and `/` into short tokens, and three of them (`/HIV+`)
#: spelled a term; beside an e-mail address that was a health breach, at 73fa16ae in about one random 300 KB picture
#: in ten (Step 0 of foxy-extras plans/l65-reading-gaps.md). 64 is the longest token in `health-terms-1` (37
#: characters) with margin, and the width PEM (64) and MIME (76) wrap at; 128 keeps one line of ordinary text read,
#: a search query joined by `+`, a portal link, a path (review F1 to F3 at 6bd9a5ab). A `=` inside a line ends it, so
#: key=value text is read; a name joined by `-` or `_` is read.
#:
#: THE ONE TRADE, STATED: text shaped like a block is not read, base64 or not. That is one line of 128 or more such
#: characters, or two or more lines of 64 or more, with a capital, a small letter and a digit. A random 64-character
#: base64 line lacks one of the three about once in 50 000 lines. Recorded beside `identifiers` with every part; the
#: replay checks it.
ENCODED_LINE_CHARS = "A-Za-z0-9+/"
ENCODED_LINE_MIN = 64
ENCODED_BLOCK_MIN = 128
ENCODED_PADDING_MAX = 2
ENCODED_NEEDS = ("[A-Z]", "[a-z]", "[0-9]")


@functools.lru_cache(maxsize=8)
def _block_pattern(chars: str, line_min: int, padding_max: int):
    """The block, compiled from its parts. Three alternatives, tried in order: two or more full lines and a last line
    that ends its line; two lines of `line_min` or more; one line. A full line is `line_min` or more characters and a
    line break, so a line's end is forced and the pattern never splits a line two ways: a line that never breaks, or a
    last line that runs on into text, costs one pass back over that line, linear in the text (RW11)."""
    line = "[%s]" % chars
    full = line + r"{%d,}\r?\n" % line_min
    end = r"={0,%d}(?=\r?\n|\Z)" % padding_max
    return re.compile("(?:%s){2,}%s+%s|%s%s{%d,}%s|%s+={0,%d}"
                      % (full, line, end, full, line, line_min, end, line, padding_max))


def _block_re():
    return _block_pattern(ENCODED_LINE_CHARS, ENCODED_LINE_MIN, ENCODED_PADDING_MAX)


def encoded_rule() -> dict:
    """The block as a ruleset definition records it (a fresh dict each call): the pattern and every part it is built
    from. It reads the same constants `_encoded_spans` reads, at call time, so the record is the rule that runs (L65
    rework 1, RW5; rework 2, RW8)."""
    return {"pattern": _block_re().pattern, "line_chars": ENCODED_LINE_CHARS, "line_min": ENCODED_LINE_MIN,
            "block_min": ENCODED_BLOCK_MIN, "padding_max": ENCODED_PADDING_MAX, "needs_each_of": list(ENCODED_NEEDS)}


def _encoded_spans(text: str) -> list:
    """Every base64 block in ``text``: ``(start, end, "encoded")``, ascending. One pass over the text, and each class
    is searched inside its block only, so the cost is linear in the text. Every part is read from the constants on
    each call, never from a copy made at import (RW5)."""
    needs = [re.compile(need) for need in ENCODED_NEEDS]
    spans = []
    for block in _block_re().finditer(text):
        start, end = block.span()
        if end - start >= ENCODED_BLOCK_MIN and all(need.search(text, start, end) for need in needs):
            spans.append((start, end, "encoded"))
    return spans


def _regex_labels(text: str) -> set:
    """The always-on layer's labels for one text. A span a health format claims is ``health_id`` (or
    ``date_of_birth``) only, never also a label in :data:`HEALTH_OUTRANKS` (R2); the same digits with no anchor keep
    the label they had before L64. Those passes read the text with the claimed values masked, as :func:`redact`
    reads it after its health passes, so a neighbour keeps its own label and detection reports what redaction writes
    (L64 rework 1, RW1; rework 2, RW12)."""
    claimed = _health_spans(text)
    labels = {label for _s, _e, label in claimed}
    masked = _masked(text, claimed)

    def read(label: str) -> str:
        return masked if label in HEALTH_OUTRANKS else text

    if EMAIL.search(read("email")):
        labels.add("email")
    if _SSN_RE.search(read("ssn_pattern")):
        labels.add("ssn_pattern")
    if _has_phone(read("phone")):
        labels.add("phone")
    if _IPV4_RE.search(read("ip_address")):
        labels.add("ip_address")
    if _has_card(read(_CARD_LABEL)):
        labels.add("credit_card")
    return labels


def _identifier_spans(text: str) -> list:
    """Every identifier :func:`_regex_labels` finds in ``text``: ``(start, end, label)``, through the same gates and
    the same masked reading, the span the one :func:`redact` replaces (a card's from its PAN's first digit). The
    replay masks the same spans: those of the identifier matches the definition finds (L64 rework 3, RW16)."""
    claimed = _health_spans(text)
    masked = _masked(text, claimed)

    def read(label: str) -> str:
        return masked if label in HEALTH_OUTRANKS else text

    spans = list(claimed)
    spans += [(start, end, "email") for start, end in email_spans(read("email"))]
    spans += [m.span() + ("ssn_pattern",) for m in _SSN_RE.finditer(read("ssn_pattern"))]
    spans += [m.span() + ("phone",) for m in _PHONE_RE.finditer(read("phone"))
              if _is_phone_number(re.sub(r"\D", "", m.group()))]
    spans += [m.span() + ("ip_address",) for m in _IPV4_RE.finditer(read("ip_address"))]
    cards = read(_CARD_LABEL)
    uuids = _uuid_spans(cards)
    for m in _CARD_CANDIDATE_RE.finditer(cards):
        offset = None if _inside_a_uuid(m, uuids) else _pan_start(m.group())
        if offset is not None:
            spans.append((m.start() + offset, m.end(), _CARD_LABEL))
    return spans


def _without_identifiers(text: str) -> str:
    """``text`` with every identifier's span and every encoded run masked, one character for one: what the word list
    reads (RW16; L65, D2). The stream's term memory reads the same."""
    return _masked(text, _identifier_spans(text) + _encoded_spans(text))


def _identifies(labels) -> bool:
    return bool(IDENTIFIER_LABELS.intersection(labels) or PRESIDIO_IDENTIFIERS.intersection(labels))


def _health_info(prompt_s: str, response_s: str, combined: set) -> bool:
    """A health term and an identifier on the SAME side (D2). The word list is read only on a side that already
    has an identifier, so a call with none pays nothing for it (Step 0 item 5), and it reads that side with the
    identifiers' spans masked, so a word inside one does not count (L64 rework 3, RW16)."""
    if not _identifies(combined):
        return False
    sides = [side for side in (prompt_s, response_s) if side and side.strip()]
    terms = health_terms.matcher()
    if len(sides) <= 1:
        # One side with text: the joined labels are that side's.
        return bool(sides) and terms.first(_without_identifiers(sides[0])) is not None
    for side in sides:
        if _regex_labels(side) & IDENTIFIER_LABELS:
            if terms.first(_without_identifiers(side)) is not None:
                return True
        elif (terms.first(_without_identifiers(side)) is not None
              and PRESIDIO_IDENTIFIERS.intersection(_presidio_signals(side))):
            return True
    return False


def detect_pii(prompt_s: str, response_s: str) -> list[str]:
    """De-duplicated PII SIGNAL labels (never raw values) for prompt+response.

    The always-on layer runs on the two joined, as it always has, with :data:`STRING_SEPARATOR` between them, so no
    match spans the prompt and the reply (L64 rework 4, RW20; a space let an anchor in the prompt reach a number in
    the reply); ``health_info`` is judged on each side alone (F2). Presidio signals are appended when the extra is
    present."""
    combined = prompt_s + STRING_SEPARATOR + response_s
    signals = _regex_labels(combined)
    signals.update(_presidio_signals(combined))
    if _health_info(prompt_s, response_s, signals):
        signals.add("health_info")
    return sorted(signals)
