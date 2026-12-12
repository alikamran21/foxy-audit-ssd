"""THE OBLIGATION SET for the phone and card detectors. Both directions, one file.

⚠ READ THIS BEFORE CHANGING EITHER DETECTOR, AND MEASURE AGAINST IT BEFORE
CHOOSING A RULE — not after.

The card boundary lost real card numbers in THREE CONSECUTIVE ROUNDS:

* hyphen-glued PANs (``card-4111111111111111``) when the boundary excluded an
  adjacent hyphen;
* the same class differently when the boundary was re-derived;
* ``ref 0 4111111111111111`` when "no PAN starts with 0" was applied to the whole
  separator-chained candidate instead of to the PAN's own first digit.

No single one of those was the defect. THE RECURRENCE WAS. Each round assembled
its corpus after picking a rule, so each corpus could only confirm the rule that
had already been chosen — and each round's false-positive measurement looked
excellent while a real detection quietly disappeared.

So this file carries BOTH DIRECTIONS as ONE set:

* ``PAN_SHAPES`` / ``PHONE_SHAPES`` — things that MUST be detected. Losing one is
  a leaked card number or phone number, which is the worst outcome available.
* ``ZERO_HEAVY*`` / ``RANDOM_UUIDS`` / ``SHA256_DIGESTS`` / ``HYPHENATED_IDS`` —
  things that must NOT be, each with its own bound and its own reasoning.
* ``UNIFORM_NONZERO_RUNS`` — a deliberate ASYMMETRY: the phone must accept these
  and the card must reject them. See its own note.

Rules for changing this file, learned the expensive way:

1. Never adjust a population and the assertion that reads it in the same change.
   If a population is genuinely wrong, replace it in its own commit with its own
   reasoning, so the two decisions can be judged apart.
2. Never dismiss a population for looking skewed. The zero-heavy UUIDs looked
   degenerate and were the only ones testing the real world.
3. A bound one step above the measured value is not a bound. State the measured
   number in the test and leave real headroom, or assert equality.
"""

from __future__ import annotations

import hashlib
import itertools
import random
import uuid

_MIX = 0x9E3779B97F4A7C15


# ── DIRECTION 1: things that MUST be detected ────────────────────────────────
#: Test PANs from the six mainstream issuers, all Luhn-valid.
REAL_PANS = [
    "4111111111111111", "4532015112830366", "5425233430109903",
    "374245455400126", "6011111111111117", "3530111333300000",
]

#: How a card number appears in text. The last group is the one that keeps
#: breaking: a stray number in FRONT of the PAN, which separator-chaining can
#: sweep into the same candidate and take the whole finding down with it.
_PAN_CONTEXTS = [
    "{}", "card {}", "Card: {}.", "PAN={}", "({})", "[{}]", '"{}"', "{},",
    "{}\n", "pay with {} today", "{}!", "#{}", "{};", "'{}'", "\t{}\t",
    "card-{}", "{}-visa", "pan-{}-exp", "-{}", "{}-", "{}_", "_{}",
    # ⚠ LEADING SEPARATED DIGITS — the S8c loss, and the reason this list exists.
    "ref 0 {}", "ref 0-{}", "ref 00 {}", "item 1 {}", "line 12 {}",
    "qty 0 - {}", "0 {}", "acct 000 {}",
]


def _grouped(pan: str, sep: str) -> str:
    return sep.join(pan[i:i + 4] for i in range(0, len(pan), 4)) if sep else pan


#: Every PAN, in every grouping, in every context. 540 shapes.
PAN_SHAPES = sorted({context.format(_grouped(pan, sep))
                     for pan, sep, context
                     in itertools.product(REAL_PANS, ["", " ", "-"], _PAN_CONTEXTS)})


# ── the RuPay PANs (SDK #225) ────────────────────────────────────────────────
def _luhn_complete(body: str) -> str:
    """``body`` plus the check digit that makes it Luhn-valid.

    Shown rather than described, because these numbers have to be honest about
    what they are: no RuPay PAN below was copied from a card, a BIN list or a
    generator site. Each is a prefix this module already documents, filled to 15
    digits from ``random.Random(225)``, with the sixteenth digit computed here.
    """
    total, alt = 0, True
    for char in reversed(body):
        digit = int(char)
        if alt:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
        alt = not alt
    return body + str((10 - total % 10) % 10)


def _synthesised_rupay() -> list:
    rng = random.Random(225)
    out = []
    for prefix in ("60", "6521", "6522", "81", "82", "508"):
        body = prefix + "".join(str(rng.randrange(10))
                                for _ in range(15 - len(prefix)))
        out.append(_luhn_complete(body))
    return out


#: ⚠ SYNTHESISED, NOT REAL, AND THE GENERATOR IS ABOVE. The six existing entries
#: in :data:`REAL_PANS` are the networks' own published TEST numbers, never
#: issued to anyone; there is no published RuPay test number to match them with,
#: so these are constructed — one per documented RuPay range, 16 digits (the
#: only length RuPay issues), Luhn-valid by construction, seeded so the corpus
#: is the same on every machine and every run.
#:
#: ⚠ AND TWO OF THEM WERE ALREADY DETECTED. ``6521…`` and ``6522…`` fall under
#: Discover's ``65``, so the 2026.08.4 gate accepted them: the overlap is
#: MEASURED (2 of 6 before, 6 of 6 after) rather than assumed, which is why they
#: are in the list instead of only the four that were missed.
RUPAY_PANS = _synthesised_rupay()

#: The six network test PANs plus the six synthesised RuPay ones.
#:
#: ⚠ A NEW NAME, AND :data:`REAL_PANS` DOES NOT MOVE. The historical figures
#: (504 of 540, 540 of 540, and every false-positive column beside them) are
#: read from the six-PAN corpus, and rule 1 of this file forbids adjusting a
#: population and the assertion that reads it in one change. So the widened set
#: is its own name and the old rows stay re-derivable forever.
REAL_PANS_2 = REAL_PANS + RUPAY_PANS

#: The same three groupings and the same contexts, over the widened set. The
#: count is derived, never typed.
PAN_SHAPES_2 = sorted({context.format(_grouped(pan, sep))
                       for pan, sep, context
                       in itertools.product(REAL_PANS_2, ["", " ", "-"],
                                            _PAN_CONTEXTS)})

#: ⚠ GENUINELY DIALABLE, and the ONLY numbers a "these are real" argument may
#: cite. ``+7 777`` is a live Kazakh mobile prefix and ``888`` is a real NANP
#: toll-free area code, so every one of these is an assignable number that
#: happens to repeat a digit. A uniform-digit rule refused ALL 60 shapes built
#: from them — see :data:`DIALABLE_PHONES` usage in test_policy_truth_1_9_0.py.
DIALABLE_PHONES = [
    "888-888-8888", "(888) 888-8888",
    "+7 777 777 7777", "7777777777", "+7 (777) 777-7777",
]

#: RESERVED OR FICTIONAL, and labelled so on purpose. ``555-01xx`` is the NANP
#: range set aside for fiction; ``555-5555``, ``111-1111`` and ``222-2222`` are
#: placeholder patterns, not assignable numbers.
#:
#: ⚠ THEY ARE STILL OBLIGATIONS. A 555 number written in a clinical note is
#: phone-shaped personal data, 1.8.0 detected it, and losing it would be a
#: regression — the detector has no way to know a number is fictional and should
#: not try. What they may NOT do is be counted as evidence that "real numbers"
#: were lost. An earlier draft of this file called all fourteen "real, dialable",
#: which inflated the justification figure for loosening the phone gate from
#: 60/60 to 96/168. The decision was right; the number was not.
FICTIONAL_PHONES = [
    "415-555-0134", "(415) 555-0134", "+1 415 555 0134", "4155550134",
    "415.555.0134", "1-800-555-0134",
    "555-555-5555", "111-111-1111", "(222) 222-2222",
]

#: Everything the phone detector must find, whatever its provenance.
REAL_PHONES = DIALABLE_PHONES + FICTIONAL_PHONES

_PHONE_CONTEXTS = ["{}", "call {} now", "Phone: {}.", "[{}]", '"{}"', "tel:{}",
                   "{},", "{}\n", "({})", "Fax: {}", "{}!", "{};"]

#: Every phone, in every context. 168 shapes.
PHONE_SHAPES = sorted({context.format(phone) for phone, context
                       in itertools.product(REAL_PHONES, _PHONE_CONTEXTS)})

#: The 60 shapes built from genuinely dialable numbers. Split out so a claim
#: about "real numbers lost" can be measured against real numbers only.
DIALABLE_PHONE_SHAPES = sorted({context.format(phone) for phone, context
                                in itertools.product(DIALABLE_PHONES,
                                                     _PHONE_CONTEXTS)})


# ── DIRECTION 2: things that must NOT be detected ────────────────────────────
def _seeded(count: int, bits) -> list:
    """Fixed seed, so a bound means the same thing on every run."""
    rng = random.Random(5)
    return [tuple(rng.getrandbits(b) for b in bits) for _ in range(count)]


#: Uniformly-random v4-shaped UUIDs. THE EASY CASE — a random 32-hex string
#: rarely holds a long enough all-digit run to chain across the hyphens.
RANDOM_UUIDS = ["%08x-%04x-%04x-%04x-%012x" % parts
                for parts in _seeded(20000, (32, 16, 16, 16, 48))]

#: ⚠ THE REAL WORLD, and the population a random-UUID corpus cannot see. Nil
#: UUIDs, low-integer UUIDs (a fixture, a migration, a "not found" path),
#: zero-padded counters and hyphen-grouped sequences. Every digit run here is a
#: placeholder, so the bound is EXACTLY ZERO for both detectors.
ZERO_HEAVY_STRICT = (
    [str(uuid.UUID(int=0))] * 50
    + [str(uuid.UUID(int=i)) for i in range(2000)]
    + ["%016d" % i for i in range(2000)]
    + ["0000-0000-0000-%04d" % i for i in range(2000)]
    + ["0" * length for length in range(13, 20)]
)

#: The strict set plus UUIDs with a zero PREFIX and a RANDOM TAIL. Those tails
#: are genuine 16-digit, 8-distinct-digit Luhn-passing runs, which no
#: content-free rule separates from a card number — so this one gets a small
#: bound and a reason, never a pretence of zero.
ZERO_HEAVY = (ZERO_HEAVY_STRICT
              + [str(uuid.UUID(int=i * _MIX % (1 << 128))) for i in range(1, 4001)])

#: ⚠ A DELIBERATE ASYMMETRY, and the two detectors disagree about it ON PURPOSE.
#: ``2222222222222222`` passes Luhn and is not a card number, so the card must
#: reject every entry here. ``888-888-8888`` is a dialable phone number, so the
#: phone must ACCEPT them. Kept as its own list precisely so neither rule can be
#: "tidied up" into the other.
UNIFORM_NONZERO_RUNS = [digit * length
                        for digit in "123456789" for length in range(13, 20)]

#: ⚠ DIRECTION 2 FOR THE LENGTH RULE, AND THE POINT OF THE WHOLE CHANGE. Each
#: entry is Luhn-valid and carries an assigned prefix, so the 2026.08.4 gate
#: (prefix + Luhn + not-uniform) accepts it — but no network issues a PAN at
#: that length, so 2026.09.3 does not.
#:
#: The ``2026_08_4`` field records what the OLD gate answered, so the change is
#: visible per case rather than as a column total: three of these were false
#: positives the old gate produced, and the two RuPay ones were rejected by it
#: for the OTHER reason (81 and 82 were not in the old table at all). Without
#: that field a reader cannot tell which cases the length rule actually fixed.
WRONG_LENGTH_RUNS = [
    ("visa at 15", _luhn_complete("4" + "0" * 13), True),
    ("mastercard at 15", _luhn_complete("51" + "0" * 12), True),
    ("amex at 16", _luhn_complete("37" + "0" * 13), True),
    ("rupay at 15", _luhn_complete("81" + "0" * 12), False),
    ("rupay at 13", _luhn_complete("82" + "0" * 10), False),
]

#: The control for the list above: the SAME prefixes at a length the network
#: DOES issue must still be cards, or "rejected by length" would be
#: indistinguishable from "rejected by prefix".
RIGHT_LENGTH_RUNS = [
    ("visa at 16", _luhn_complete("4" + "0" * 14)),
    ("mastercard at 16", _luhn_complete("51" + "0" * 13)),
    ("amex at 15", _luhn_complete("37" + "0" * 12)),
    ("rupay at 16", _luhn_complete("81" + "0" * 13)),
    # ⚠ THE OVERLAP, EVERY LENGTH, BECAUSE THE FIRST VERSION LOST THREE OF THEM.
    # `6521` is RuPay (16 only) and sits INSIDE Discover's `65` (16-19). The gate
    # resolved the issuer longest-prefix-first and then read only that network's
    # lengths, so 17, 18 and 19 digits beginning `6521` — Luhn-valid, detected by
    # every ruleset from 2026.08.4 through 2026.09.2 — became UNDETECTABLE. A
    # widening release that loses a real card is the defect class #225 exists to
    # fix, so the whole sub-block is pinned rather than one representative:
    # `6521` at each of Discover's four lengths, and `6011` beside it as the
    # control that a non-overlapping Discover prefix behaves identically.
    ("discover via 6521 at 16", _luhn_complete("6521" + "0" * 11)),
    ("discover via 6521 at 17", _luhn_complete("6521" + "0" * 12)),
    ("discover via 6521 at 18", _luhn_complete("6521" + "0" * 13)),
    ("discover via 6521 at 19", _luhn_complete("6521" + "0" * 14)),
    ("discover 6011 at 16", _luhn_complete("6011" + "0" * 11)),
    ("discover 6011 at 17", _luhn_complete("6011" + "0" * 12)),
    ("discover 6011 at 18", _luhn_complete("6011" + "0" * 13)),
    ("discover 6011 at 19", _luhn_complete("6011" + "0" * 14)),
]

#: ⚠ THE OVERLAP FROM THE OTHER SIDE: prefixes that match MORE THAN ONE network,
#: with every length any of them issues at, and what must happen.
#:
#: `length_allowed` asks whether ANY matching network issues at this length, so
#: a shorter prefix can rescue a length the longest one forbids — and must not
#: rescue a length NO matching network issues at, or the rule would decay into
#: "an assigned prefix" and the build-id column would come straight back. The
#: third field is that answer, and the two directions are in one list on purpose:
#: separating them is how the first version came to assert only the half it got
#: right.
OVERLAPPING_PREFIX_LENGTHS = [
    # `6521` — RuPay (16) inside Discover's `65` (16-19)
    ("6521 at 16 (both)", _luhn_complete("6521" + "0" * 11), True),
    ("6521 at 17 (discover only)", _luhn_complete("6521" + "0" * 12), True),
    ("6521 at 19 (discover only)", _luhn_complete("6521" + "0" * 14), True),
    ("6521 at 13 (neither)", _luhn_complete("6521" + "0" * 8), False),
    ("6521 at 14 (neither)", _luhn_complete("6521" + "0" * 9), False),
    ("6521 at 15 (neither)", _luhn_complete("6521" + "0" * 10), False),
    # `6522` — the same overlap, the other RuPay prefix
    ("6522 at 18 (discover only)", _luhn_complete("6522" + "0" * 13), True),
    ("6522 at 15 (neither)", _luhn_complete("6522" + "0" * 10), False),
    # `81` — RuPay ALONE, 16 only. The control that "any matching network" did
    # not become "any length": these are the build-id shapes the release exists
    # not to flag.
    ("81 at 13 (rupay only, wrong length)", _luhn_complete("81" + "0" * 10), False),
    ("81 at 14 (rupay only, wrong length)", _luhn_complete("81" + "0" * 11), False),
    ("81 at 15 (rupay only, wrong length)", _luhn_complete("81" + "0" * 12), False),
    ("81 at 16 (rupay only, right length)", _luhn_complete("81" + "0" * 13), True),
]

#: ⚠ THE POPULATION WHOSE ABSENCE HID A FALSE POSITIVE FOR A WHOLE REVIEW
#: CYCLE. Every UUID in ``RANDOM_UUIDS`` and ``ZERO_HEAVY`` stands alone or after
#: a space, and the 2026.09.3 UUID rule anchored on the maximal ``[0-9A-Fa-f-]``
#: run around the candidate — so gluing ANY word to a UUID with a hyphen swept
#: that word's trailing hex-ish letter into the run, broke the 8-4-4-4-12 match
#: and switched the rule off. "Random UUIDs 4 of 20 000 -> 0 of 20 000" was
#: therefore true and useless: the shape that actually occurs in the wild, and
#: literally the shape of ``HYPHENATED_IDS`` (``build-%d-rc1``), was a NEW false
#: positive the whole battery of rates could not see.
#:
#: The prefixes are chosen for the two paths through the boundary rule: ``abc``
#: and ``def`` are all hex characters, ``build`` and ``release`` are not, and
#: ``deadbeef`` is eight hex characters — which must NOT be read as a UUID
#: starting eight characters in, so it is here as the control in the other
#: direction and is expected to remain a detection, not a rejection.
#:
#: A NEW population with its OWN bound. The older UUID rates keep their
#: populations untouched, so the historical pairs stay re-derivable.
_GLUE = ("build", "release", "abc", "def", "trace", "run")
UUIDS_IN_CONTEXT = [
    template % uuid_text
    for uuid_text in RANDOM_UUIDS[:2000] + [
        "00000000-0000-0819-8108-420735282737"]
    for template in tuple("%s-%%s" % word for word in _GLUE)
    + tuple("%%s-%s" % word for word in _GLUE)
    + ("%s", "id %s", "(%s)", "[%s]", "<%s>", "%s.", "%s,", "v1/%s/edit")
]

#: Real SHA-256 digests — the population #215 was reported against.
SHA256_DIGESTS = [hashlib.sha256(str(i).encode()).hexdigest()
                  for i in range(20000)]

#: Hyphen-delimited 13-15 digit ids. NOT a regression class: 1.8.0 flagged these
#: at the same rate, because a Luhn-passing hyphen-separated run is what a card
#: number looks like. Kept so that stays measured rather than assumed.
HYPHENATED_IDS = ["build-%d-rc1" % ((n * _MIX) % 10 ** 15 + 10 ** 12)
                  for n in range(1, 20001)]

#: Named cases from the reviews, asserted individually as well as by rate. A rate
#: can drift; a named case cannot come back quietly.
NAMED_PLACEHOLDERS = [
    "patient record 00000000-0000-0000-0000-000000000000 not found",
    # ⚠ THE ONE THE 2026.09.3 TABLE WOULD HAVE TURNED INTO A CARD. Its tail is a
    # 16-digit Luhn-passing run starting 8108 — which is RuPay's 81 — so adding
    # the RuPay prefixes made this a card by prefix, length AND checksum, and
    # the zero-heavy column would have gone 0 -> 1. The UUID-shape rejection in
    # `pii._pan_start` is what keeps it at 0. It is in ZERO_HEAVY by rate
    # already; named here because a rate can drift and a named case cannot come
    # back quietly (this file's own rule).
    "00000000-0000-0819-8108-420735282737",
    # ⚠ THE SAME UUID WITH A WORD GLUED TO IT BY A HYPHEN, WHICH DEFEATED THE
    # RULE ENTIRELY IN THE FIRST VERSION. The rejection anchored on the maximal
    # `[0-9A-Fa-f-]` run around the candidate, so the `d` of `build` joined that
    # run, the 8-4-4-4-12 match failed and the candidate came back as a card.
    # These two contexts are the population the rule exists for — HYPHENATED_IDS
    # is literally `build-%d-rc1` — so the rate said "random UUIDs 4 -> 0" while
    # the shape that actually occurs was a NEW false positive. Both spellings
    # are here because `abc-` (all hex-ish letters) and `build-` (mixed) take
    # different paths through the boundary lookaround.
    "build-00000000-0000-0819-8108-420735282737",
    "abc-00000000-0000-0819-8108-420735282737",
    "build-00000000-0000-0819-8108-420735282737-rc1",
    "id 12345678-0000-0000-0000-000000000000",
    "0000-0000-0000-0000",
    "0000000000000000",
    "account 000000000000000 pending",
    "seq 0000-0000-0000-0001",
    "trace 00000000-0000-4000-8000-000000000000",
    "order 00000000000000000000 shipped",
    "0000000000000",
    "0000000000",
    "call 000-000-0000 now",
]

#: Named cases from the reviews that MUST be detected, paired with the label they
#: must carry. The other half of NAMED_PLACEHOLDERS, and the half that was
#: missing each time a real detection was lost.
NAMED_OBLIGATIONS = [
    ("ref 0 4111111111111111", "credit_card"),
    ("ref 0-4111111111111111", "credit_card"),
    ("ref 00 4111111111111111", "credit_card"),
    ("card-4111111111111111", "credit_card"),
    ("4111-1111-1111-1111-visa", "credit_card"),
    ("Card 4532015112830366 on file.", "credit_card"),
    ("888-888-8888", "phone"),
    ("(888) 888-8888", "phone"),
    ("+7 777 777 7777", "phone"),
    ("call 415-555-0134 now", "phone"),
]
