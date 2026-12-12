"""Assigned issuer identification numbers (IINs), as a fact about the card system.

A payment card number is not an arbitrary Luhn-passing digit run. Its leading
digits are an ISSUER IDENTIFICATION NUMBER assigned under ISO/IEC 7812, and the
assignments are public and stable. A 16-digit run that passes Luhn but begins
``8108`` is not a card number that this SDK failed to recognise — it is not a
card number.

WHY THIS IS ITS OWN MODULE
--------------------------
Buried inside ``pii.py`` as a regex alternation, this reads as a heuristic
somebody tuned. It is not: it is a table anyone can check against the issuers'
own published ranges, and it should be legible as one. Keeping it here also
means the guard in ``tests/`` can read the SAME table it is testing rather than
restating it — a restated table is a second copy that drifts.

It lives in the PACKAGE rather than beside the corpora in ``tests/fixtures/``
because ``pii`` imports it at runtime and ``tests/`` does not ship as an
importable package in the wheel.

THE MAJOR INDUSTRY IDENTIFIER
-----------------------------
The first digit is the MII. Only some are financial, which is why the table has
holes rather than being a range:

    0  ISO/TC 68              5  banking and financial (Mastercard)
    1  airlines               6  merchandising and banking (Discover, UnionPay)
    2  airlines and financial 7  petroleum
    3  travel and entertainment (Amex, Diners, JCB)
    4  banking and financial (Visa)
    8  healthcare, telecommunications
    9  national assignment

⚠ ``81`` IS RuPay, AND :data:`ASSIGNED_IINS` STILL DOES NOT CARRY IT — ON
PURPOSE, BECAUSE THAT TABLE IS HISTORY NOW. Getting this label right matters
more than the decision did. An earlier draft of this paragraph called 81 a
UnionPay mislabel and reasoned from the MII: WRONG. 81 is a real, assigned range
belonging to **RuPay**, India's domestic card network — so excluding it was not
the removal of a bogus listing, it was a **deliberate false negative on real
cards**, and the next reader has to see it as that.

RuPay's ranges are 60, 6521, 6522, 81, 82 and 508. Two of them, 6521 and 6522,
were ALREADY ACCEPTED by the old table — they fall under Discover's ``65``. The
other four were not, so until 2026.09.3 a RuPay PAN outside 65xxxx was missed.

WHAT THE OLD TABLE DECIDED, AND WHY IT WAS RIGHT AT THE TIME (2026.08.4)
-----------------------------------------------------------------------
The trade stood on the measurement: adding 81 as a bare prefix detected no PAN
in the obligation corpus and cost 20 build-id false positives plus the ONE
zero-heavy false positive that keeps that column at zero,
``00000000-0000-0819-8108-420735282737``. So it bought nothing measurable and
cost something measurable — but there was NO RuPay CARD ANYWHERE IN THE CORPUS,
so "buys nothing" was a statement about the fixtures and not about the world.
That is exactly the blind spot :func:`starts_with_assigned_iin` warns about, and
the paragraph ended: *if RuPay coverage matters to you, add 60, 81, 82 and 508,
mint a ruleset, and expect the build-id column to rise.*

WHAT 2026.09.3 DOES INSTEAD — NOT A PREFIX FLIP (SDK #225)
-----------------------------------------------------------
Adding the four prefixes to a table that only knows PREFIXES would have raised
the build-id column exactly as that paragraph predicted: measured on the same
corpus, 621 → 681 of 20 000. So the prefixes did not move. :data:`ISSUERS_2`
is a second table that knows something the first one does not — **the LENGTHS
each network issues at** — and a card number is then a run that carries an
assigned prefix AND is a length that network actually issues.

That reverses the sign of the trade, because the 20 build ids ``81`` would have
admitted are 13-15 digits and RuPay issues at 16 only. Measured on the same
corpora, same populations, one run (the columns are in ``pii.py``'s table and
re-derived by ``test_stated_figures``):

* synthesised RuPay PANs detected: **2 of 6** → **6 of 6** (the two were the
  6521/6522 ones Discover's ``65`` already covered);
* Luhn-passing build ids: **621 of 20 000** → **126 of 20 000**;
* random UUIDs: **4 of 20 000** → **0 of 20 000**;
* zero-heavy ids: **0 of 10 057** → **0 of 10 057**, which takes the UUID rule
  in :func:`pii._pan_start` to hold: with the lengths alone the named survivor
  ``00000000-0000-0819-8108-420735282737`` becomes a card (81, 16 digits,
  Luhn), so that column would have gone 0 → 1;
* the PAN set: **540 of 540 → 540 of 540**, asserted as a SET in both
  directions, so nothing the old gate found was traded away for this.

⚠ AND THE LIMIT DID NOT GO AWAY, IT GOT SMALLER. Nine networks are named here.
A regional or private-label issuer outside those nine is still missed, and
``PAN_SHAPES`` still cannot see that, because it is built from mainstream test
cards which carry valid IINs by construction. #219 is the standing reminder
that a corpus only disproves what it contains.

SOURCES, AND WHAT I COULD NOT READ (checked 2026-09-22)
--------------------------------------------------------
ISO/IEC 7812-1 defines the PAN's structure (MII, IIN, account number, check
digit) and is the standard every row below implements. It is **paywalled and
was not read**; ITU-T's IIN page (https://www.itu.int/en/ITU-T/inr/forms/pages/iin.aspx,
read 2026-09-22) confirms the registration machinery but covers MII 89,
telecommunications, and states no payment-card length.

Every per-network range and length below was read on 2026-09-22 from
**Wikipedia, "Payment card number"**
(https://en.wikipedia.org/wiki/Payment_card_number) — a **SECONDARY** source,
cited as one. Each ``Issuer.source`` says so in its own row, and says what else
was attempted:

* **Discover Global Network** publishes an IIN Range Summary at
  https://www.discoverglobalnetwork.com/content/dam/discover/en_us/dgn/docs/IPP-VAR-Enabler-Compliance.pdf
  — reachable, but its text is CID-encoded and could not be machine-read here,
  so it is cited as a primary location that was NOT read.
* **NPCI**, which operates RuPay, returns **HTTP 403** to an automated fetch of
  both its RuPay FAQ (https://www.npci.org.in/what-we-do/rupay/faqs) and its
  acquirer integration guide. RuPay's 16-digit length therefore rests on the
  secondary source; the six ranges rest on it and on this module's own prior
  research, which a review already corrected once (see the paragraph above).
  **A primary NPCI confirmation is TBD** and is named as such in the report
  that shipped this table.

⚠ WHY A SECONDARY SOURCE IS ALLOWED TO DECIDE A LENGTH, AND WHICH WAY IT ERRS.
A length rule can only ever REJECT — so a length that is too NARROW loses a real
card, which is the worst outcome this detector has. Where the source gives a
range the table takes the WHOLE range (Discover, Diners, JCB, UnionPay and
Maestro are ranges, not lists), and no row was narrowed for tidiness. If a
network issues at a length not listed here, that card is missed, and that is the
same class of limit as a private-label issuer: stated, not hidden.

⚠ AND A ROW CAN NARROW ANOTHER ROW WITHOUT EITHER LOOKING NARROW, WHICH IS HOW
THE PARAGRAPH ABOVE WAS FALSE FOR ONE REVIEW CYCLE. The prefixes here are not a
partition: ``6521`` (RuPay, 16 only) sits inside ``65`` (Discover, 16-19). The
first version of ``length_allowed`` resolved the issuer with ``issuer_for`` —
longest prefix wins — and then consulted only THAT network's lengths, so adding
RuPay made ``65210000000000009`` undetectable although every row in the table
was copied faithfully from its source. No length was narrowed; the LOOKUP was.
The gate now asks whether ANY network issuing from a matching prefix issues at
this length, and ``issuer_for`` is for naming a network in a report and decides
nothing. See :func:`issuers_matching`.

⚠ THIS TABLE IS AN INPUT TO THE FROZEN RULESET, AND IT IS NOW HASHED INTO IT.
It did not used to be. The ruleset recorded the validator NAME
``luhn+iin+distinct`` and nothing more, so adding one prefix here flipped
``replay(load("2026.08.4"), …)`` from no match to ``phi.credit_card`` while the
ruleset digest stayed ``13569591…`` and ``drift()`` stayed None — a sealed
ruleset whose meaning moved with its fingerprint unmoved. That is SDK #220 one
layer down: 1.10.0 exists to make the digest identify the rules, and a rule that
consults unhashed data is not identified by it.

:data:`TABLE_DIGEST` closes it. ``describe_live`` records the digest inside the
``credit_card`` entry, so it reaches ``hash_of`` like any pattern: an edit here
moves the ruleset hash, ``drift()`` goes non-None, and a row minted under a
different table is caught by ``explain``'s existing ``ruleset_mismatch`` rather
than replayed under rules that were never its own. A change to this table is
still a change to what the validator MEANS, and still takes a new validator name
and a new ruleset version — but now nothing has to remember that for it to hold.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass


def _span(low: int, high: int) -> tuple[str, ...]:
    """Every prefix from ``low`` to ``high`` inclusive, as strings of equal width."""
    return tuple(str(n) for n in range(low, high + 1))


#: Issuer -> the prefixes it has been assigned. Grouped by network so the table
#: can be checked against each issuer's own published ranges one row at a time.
ASSIGNED_IINS: dict[str, tuple[str, ...]] = {
    # Visa is the whole of MII 4.
    "visa": ("4",),
    # Mastercard's original 51-55, plus the 2-series opened in 2017.
    "mastercard": _span(51, 55) + _span(2221, 2720),
    "amex": ("34", "37"),
    "discover": ("6011", "65") + _span(644, 649),
    # Diners Club International; 3095 sits outside the 300-305 block.
    "diners": _span(300, 305) + ("3095", "36", "38", "39"),
    "jcb": _span(3528, 3589),
    # UnionPay: 62. See the module docstring on why 81 is not here.
    "unionpay": ("62",),
    "maestro": ("5018", "5020", "5038", "5893",
                "6304", "6759", "6761", "6762", "6763"),
}

#: Flattened and deduplicated, in a stable order.
#:
#: ⚠ THE ORDER IS FOR READERS AND DIFFS, NOT FOR MATCHING, and the first draft of
#: this comment said otherwise — "longest first, so a lookup tests the most
#: specific prefix it can". That is not what happens. ``str.startswith`` with a
#: tuple asks whether ANY member matches; there is no most-specific-wins rule to
#: exploit and no ambiguity to resolve, because every question here is a yes/no
#: about membership rather than a lookup of which network. Reversing this sort
#: changes nothing, which is exactly why the sentence had to go: a comment that
#: claims a mechanism the code does not have is a lie a reader will act on.
_PREFIXES: tuple[str, ...] = tuple(sorted(
    {prefix for prefixes in ASSIGNED_IINS.values() for prefix in prefixes},
    key=lambda p: (-len(p), p)))


#: SHA-256 over the canonical JSON of the SORTED FLAT PREFIX SET — the thing
#: that actually decides an answer.
#:
#: Deliberately NOT over ``ASSIGNED_IINS``. The grouping by network is for
#: readers: moving ``37`` from ``amex`` to ``visa`` would be wrong and confusing
#: and would change no verdict, so hashing the grouped mapping would mint a
#: ruleset version for an edit that alters nothing. Same asymmetry ``ruleset.py``
#: already applies to rule ordering, and for the same reason — a version that
#: moves on inert edits teaches people to ignore it moving.
#:
#: Same recipe as :func:`ruleset.hash_of` so an independent verifier
#: reimplementing one gets the other for free.
TABLE_DIGEST: str = hashlib.sha256(
    json.dumps(sorted(_PREFIXES), sort_keys=True, separators=(",", ":"),
               ensure_ascii=True).encode("utf-8")).hexdigest()


# ── the 2026.09.3 table: prefixes AND the lengths each network issues ───────
#
# ⚠ A SECOND TABLE, NOT AN EDIT TO THE FIRST. `ASSIGNED_IINS` and
# :data:`TABLE_DIGEST` are the data behind the validator names
# `luhn+iin+distinct`, `luhn+iin+distinct+suffix` and everything 2026.08.4
# through 2026.09.2 recorded. Those names keep meaning what they meant on the
# day each row was written, which means this data has to stay byte-identical
# forever. The new behaviour takes a NEW name bound to THIS table.
@dataclass(frozen=True)
class Issuer:
    """One network: the prefixes it issues from, the PAN lengths it issues at.

    ``source`` is where the row was checked and when, and whether that source is
    primary or secondary. It is prose for a reader and it is NOT hashed — see
    :data:`TABLE_DIGEST_2` for why the digest covers only what decides an answer.
    """

    prefixes: tuple
    lengths: tuple
    source: str


_WIKI = ("Wikipedia, \"Payment card number\", issuer table, read 2026-09-22 "
         "(https://en.wikipedia.org/wiki/Payment_card_number), SECONDARY")

#: Network -> what it issues. The lengths are the point: a Luhn-passing run
#: carrying an assigned prefix at a length its network does not issue is not a
#: card number, and that is what separates a RuPay PAN from the 13-15 digit
#: build ids that share its prefixes.
ISSUERS_2: dict = {
    "visa": Issuer(("4",), (13, 16, 19), _WIKI),
    "mastercard": Issuer(_span(51, 55) + _span(2221, 2720), (16,), _WIKI),
    "amex": Issuer(("34", "37"), (15,), _WIKI),
    "discover": Issuer(("6011", "65") + _span(644, 649), (16, 17, 18, 19),
                       _WIKI + "; Discover Global Network publishes an IIN Range "
                       "Summary (discoverglobalnetwork.com IPP-VAR-Enabler-"
                       "Compliance.pdf): reachable 2026-09-22, text CID-encoded, "
                       "PRIMARY NOT READ"),
    "diners": Issuer(_span(300, 305) + ("3095", "36", "38", "39"),
                     (14, 15, 16, 17, 18, 19), _WIKI),
    "jcb": Issuer(_span(3528, 3589), (16, 17, 18, 19), _WIKI),
    "unionpay": Issuer(("62",), (16, 17, 18, 19), _WIKI),
    "maestro": Issuer(("5018", "5020", "5038", "5893",
                       "6304", "6759", "6761", "6762", "6763"),
                      tuple(range(12, 20)), _WIKI),
    # ⚠ THE ROW THIS VERSION EXISTS FOR, AND THE ROW THAT OVERLAPS ANOTHER.
    # 6521 and 6522 are listed even though Discover's `65` already covers them
    # as a prefix, because `60`, `81`, `82` and `508` need a row and a row needs
    # its whole range. They are NOT a statement that a 6521 card is 16 digits
    # and nothing else: `65` still claims 16-19, the two ranges genuinely
    # overlap, and `length_allowed` accepts a run when ANY matching network
    # issues at its length.
    #
    # ⚠ READING THIS ROW AS "the most specific answer" COST A REAL CARD. The
    # first cut resolved one issuer longest-prefix-first and read only its
    # lengths, so `65210000000000009` — 17 digits, Luhn-valid, detected by
    # 2026.08.4 through 2026.09.2 — stopped being a card the moment RuPay was
    # added. Every row here was copied faithfully from its source; the LOOKUP
    # was what narrowed. See :func:`issuers_matching`.
    "rupay": Issuer(("60", "6521", "6522", "81", "82", "508"), (16,),
                    _WIKI + "; NPCI (RuPay's operator) returns HTTP 403 to an "
                    "automated fetch of its FAQ and acquirer guide, so a PRIMARY "
                    "confirmation is TBD; the six ranges also rest on this "
                    "module's own prior research, corrected once at review"),
}


def issuers_matching(digits: str, table: dict = None) -> tuple:
    """EVERY network whose prefix this run begins with, longest prefix first.

    ⚠ THE PLURAL IS THE POINT, AND IT IS THE FIX FOR A DEFECT THIS MODULE
    SHIPPED. ``issuer_for`` answers "which ONE network", and the first version
    of :func:`length_allowed` asked it and then consulted only that network's
    lengths. That silently NARROWED an overlapping range: ``6521`` is RuPay's
    longest matching prefix and RuPay issues at 16 only, so ``65210000000000009``
    — 17 digits, Luhn-valid, a Discover card under ``65`` (16-19) and DETECTED
    by every ruleset from 2026.08.4 through 2026.09.2 — stopped being detected
    the moment RuPay was added. A widening release that made a real card
    undetectable is the exact defect class SDK #225 exists to fix, and the
    module's own "which way it errs" paragraph had become false while claiming
    the opposite.

    The prefixes in this table are not a partition. ``65`` and ``6521`` are two
    ISSUING RANGES that overlap, and a 17-digit run beginning ``6521`` is
    genuinely a plausible Discover card AND not a plausible RuPay one. The
    question a detector must ask is therefore "does ANY network issue at this
    prefix and this length", not "what would the most specific label be".
    """
    table = ISSUERS_2 if table is None else table
    hits = [(len(prefix), network)
            for network, issuer in table.items()
            for prefix in issuer.prefixes
            if digits.startswith(prefix)]
    # Longest prefix first, then the network NAME — see issuer_for on why the
    # second key is written down rather than left to whatever order the dict
    # happens to have.
    return tuple(network for _length, network in sorted(hits, key=lambda h: (-h[0], h[1])))


def issuer_for(digits: str, table: dict = None):
    """Which network to NAME for these leading digits — longest prefix wins.

    ⚠ THIS IS FOR REPORTING, AND IT DECIDES NOTHING. :func:`length_allowed` is
    the gate, and it consults EVERY matching network (see
    :func:`issuers_matching` for the card this distinction rescued). A label has
    to pick one; a verdict must not.

    ⚠ THE OLD TABLE HAS NO SUCH RULE AND DID NOT NEED ONE. ``_PREFIXES`` answers
    a yes/no membership question, where overlap is harmless: ``6521`` and ``65``
    both being present changes no answer. Here the answer names WHICH NETWORK,
    so ``6521`` (RuPay) and ``65`` (Discover) genuinely disagree about the label
    and most-specific-wins resolves it. The comment on ``_PREFIXES`` says the
    old table never had this; this is where it arrived.

    ⚠ AND THE TIE RULE IS THE NETWORK NAME, ASSERTED, NOT DICT ORDER. Two
    networks could publish the same prefix at the same length — the table has no
    such pair today, and this module's docstring advertises adding networks as
    the extension path, so the first person to add one would otherwise get an
    answer that depends on where they typed the row. Alphabetical is arbitrary;
    being WRITTEN DOWN and asserted is not.
    """
    matching = issuers_matching(digits, table)
    return matching[0] if matching else None


def length_allowed(digits: str, table: dict = None) -> bool:
    """Does ANY network issuing from this prefix issue at this LENGTH?

    ``False`` when no network claims the prefix at all — an unknown issuer has
    no lengths, and answering True there would make the rule vacuous for exactly
    the runs it exists to reject.

    ⚠ ANY, NOT THE MOST SPECIFIC ONE. See :func:`issuers_matching`. The two
    properties this has to keep, both measured on the checked-in corpora rather
    than argued:

    * ``81`` at 13, 14 or 15 digits is still REJECTED. Only RuPay claims ``81``,
      and RuPay issues at 16 — so admitting RuPay's ranges still costs no
      build-id false positives. "Any matching network" is not "any length".
    * ``6521`` at 17, 18 and 19 is ACCEPTED, through Discover's ``65``, which is
      what the four rulesets before this one did.
    """
    table = ISSUERS_2 if table is None else table
    length = len(digits)
    return any(length in issuer.lengths
               for issuer in table.values()
               for prefix in issuer.prefixes
               if digits.startswith(prefix))


#: SHA-256 over the canonical JSON of the sorted flat ``[[prefix, [lengths]]]``
#: list — the pairs that actually decide an answer.
#:
#: Same asymmetry as :data:`TABLE_DIGEST`, one step further: the NETWORK NAMES
#: and the ``source`` prose are for readers, so moving ``37`` from ``amex`` to
#: ``visa`` would be wrong and confusing and would change no verdict — but
#: changing ``37``'s LENGTHS changes verdicts, so the lengths are inside the
#: digest and the grouping is not. A ruleset version that moved on an inert
#: regrouping would teach people to ignore it moving.
TABLE_DIGEST_2: str = hashlib.sha256(
    json.dumps(sorted(([prefix, list(issuer.lengths)]
                       for issuer in ISSUERS_2.values()
                       for prefix in issuer.prefixes)),
               sort_keys=True, separators=(",", ":"),
               ensure_ascii=True).encode("utf-8")).hexdigest()


def starts_with_assigned_iin(digits: str) -> bool:
    """Do these digits begin with a prefix any card network actually issues?

    ⚠ WHAT A FALSE HERE MEANS, AND WHAT IT DOES NOT. It means no network in
    :data:`ASSIGNED_IINS` issues from that prefix. It does NOT mean the number is
    definitely not a card: a regional or private-label issuer outside this table
    would be rejected here and its card would go undetected. That is a real
    limit, it is stated in the README and the changelog beside the number it
    improves, and it is why this table is grouped and sourced rather than
    minimised — a prefix dropped for tidiness is a card that leaks.
    """
    return digits.startswith(_PREFIXES)


__all__ = ["ASSIGNED_IINS", "ISSUERS_2", "Issuer", "TABLE_DIGEST",
           "TABLE_DIGEST_2", "issuer_for", "issuers_matching", "length_allowed",
           "starts_with_assigned_iin"]
