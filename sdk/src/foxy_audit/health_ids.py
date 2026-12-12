"""Health identifier formats, their check digits, and the anchored date of birth (L64, ruleset 2026.11.1).

`pii.detect_pii` labels a value found here `health_id` (or `date_of_birth`), and `pii.redact` replaces the VALUE
only: the anchor word in front of it stays, so a redacted prompt still says what was removed. `introspect.replay`
reads the same table and the same validators by the names a frozen ruleset records.

WHY MOST FORMATS NEED AN ANCHOR WORD
====================================
A check digit is a weak filter on its own. Measured at L64's Step 0 on 100 000 generated US telephone numbers, the
share that passes each 10-digit rule: NHS 9.1%, Ontario 10.1%, Australian Medicare 6.2%, NPI 1.3%, BC 1.0%. So
each of those is detected only behind an anchor word ("NHS number", "NPI", "PHN" and so on, case-blind, at most
four separator characters between). Two formats are distinctive enough to stand alone, and were measured before
they shipped that way (Amendment 1, R1): the US MBI (eleven characters in fixed letter and digit positions, upper
case only, with or without its two hyphens) and the Australian IHI (sixteen digits that begin 800360 and pass
Luhn). `R1_RANDOM_HITS` states their rate on random input.

EACH VALIDATOR NAME KEEPS ITS MEANING FOREVER
============================================
A ruleset records each format's validator by NAME, and rows in customers' chains record the ruleset. Changing what
a name means would re-date every row that names it, so a rule that changes takes a NEW name and a new ruleset,
exactly as the card validators do (`introspect._VALIDATORS`).

WHERE EACH RULE COMES FROM
==========================
Each format's `source` says, and says SECONDARY where the issuing body does not publish the rule itself
(Amendment 1, O1): the DEA's check digit, Australian Medicare's weights, the IHI's Luhn and Ontario's Luhn. The
specifications are kept, with their sha256, in foxy-extras `evidence/l64/`. Brazil's CNS and Quebec's RAMQ are NOT
detected: no primary specification could be read (2026-11-15).

WHAT IS NOT DETECTED, STATED
============================
A health identifier written with no anchor word (other than an MBI or an IHI); a medical record number in any
shape but one token (letters then digits) or hyphen-joined digit groups after an anchor (no standard format exists:
HL7 v2 types it MR and leaves the shape to each facility; a space-grouped one is not read, because a space would let
it run into the next number); a date of birth with no anchor, or a year alone; ages over 89 and other dates about the person
(admission, discharge, death). Measured, not guaranteed.
"""

from __future__ import annotations

import re

# ── the shared pieces of every anchored pattern ──────────────────────────────
#: Not inside a word or a number on the left of an anchor or an unanchored value.
_BEFORE = r"(?<![A-Za-z0-9])"
#: Not followed by a letter or a digit: a value is a whole token.
_AFTER = r"(?![A-Za-z0-9])"
#: "number", "no.", "num." or "#" after an anchor word.
_NUMBER = r"(?:\s+(?:number|no\.?|num\.?|#))?"
#: What may sit between the anchor and the value: at most four of space : = # ( - and then "is" or "was".
#: Never a letter run and never the re-check's stand-in (`~`), so a redacted value cannot let the pattern slide
#: on to the next number (`policy._MARKER_STANDIN`).
_GAP = r"[\s:=#(\-]{0,4}(?:(?:is|was)\s+)?"


def _anchored(anchor: str, value: str) -> str:
    return _BEFORE + "(?:" + anchor + ")" + _GAP + "(" + value + ")" + _AFTER


#: name -> the format: its pattern (ONE capturing group, the value), its compile flags by name, the validator that
#: must accept the value, whether it needs an anchor word, and where the rule comes from. The pattern, flags and
#: validator are recorded in the ruleset definition (`ruleset.describe_live`); `anchored` and `source` are prose.
FORMATS = {
    "nhs": {
        "pattern": _anchored(r"nhs" + _NUMBER, r"[0-9]{3}(?P<s>[ \-]?)[0-9]{3}(?P=s)[0-9]{4}"),
        "flags": ["IGNORECASE"], "validator": "nhs-mod11", "anchored": True,
        "source": "NHS England Data Dictionary, NHS NUMBER: ten digits, the tenth a modulus 11 check "
                  "(archive.datadictionary.nhs.uk, release May 2024; read 2026-11-15)"},
    "npi": {
        "pattern": _anchored(r"(?:npi|national\s+provider\s+(?:identifier|id))" + _NUMBER, r"[0-9]{10}"),
        "flags": ["IGNORECASE"], "validator": "npi-luhn-80840", "anchored": True,
        "source": "CMS, NPIcheckdigit.pdf, and the NPI final rule (69 FR 3434): ten digits, the first 1 or 2, "
                  "Luhn over the prefix 80840 (read 2026-11-15)"},
    "dea": {
        "pattern": _anchored(r"dea(?:\s+registration)?" + _NUMBER, r"[A-Za-z]{2}[0-9]{7}"),
        "flags": ["IGNORECASE"], "validator": "dea-check", "anchored": True,
        "source": "DEA Pharmacist's Manual 2022 (DEA-DC-046R1) p43: two letters and seven digits, the example "
                  "MJ3614511. The check digit rule is SECONDARY: the DEA does not publish it (read 2026-11-15)"},
    "au_medicare": {
        "pattern": _anchored(r"medicare(?:\s+card)?" + _NUMBER,
                             r"[2-6][0-9]{3}(?P<s>[ \-]?)[0-9]{5}(?P=s)[0-9](?:(?P=s)[1-9])?"),
        "flags": ["IGNORECASE"], "validator": "au-medicare-weights", "anchored": True,
        "source": "Services Australia: ten digits on the card, the last the issue number, and an IRN of 1 to 9. "
                  "The weights 1,3,7,9,1,3,7,9 are SECONDARY (HL7 Australia AU Base; read 2026-11-15)"},
    "ihi": {
        "pattern": _BEFORE + r"(8003(?P<s>[ \-]?)60[0-9]{2}(?P=s)[0-9]{4}(?P=s)[0-9]{4})" + _AFTER,
        "flags": [], "validator": "ihi-luhn-800360", "anchored": False,
        "source": "SECONDARY: HL7 Australia AU Base, the IHI profile (sixteen digits, the prefix 800360, Luhn); "
                  "the Australian Digital Health Agency's own specification could not be fetched (2026-11-15)"},
    "ontario": {
        "pattern": _anchored(r"(?:ohip|health\s+card|health\s+number)" + _NUMBER,
                             r"[1-9][0-9]{3}(?P<s>[ \-]?)[0-9]{3}(?P=s)[0-9]{3}")[:-len(_AFTER)]
                   + r"(?:[ \-]?[A-Za-z]{1,2})?" + _AFTER,
        "flags": ["IGNORECASE"], "validator": "ontario-luhn", "anchored": True,
        "source": "Ontario Ministry of Health, HCV technical specification: ten digits, the first not 0, and a "
                  "version code of up to two letters. The Luhn check is SECONDARY: the Ministry names a mod 10 "
                  "check without publishing it (read 2026-11-15)"},
    "bc_phn": {
        "pattern": _anchored(r"(?:phn|personal\s+health\s+number)(?:\s+(?:no\.?|#))?",
                             r"9[0-9]{3}(?P<s>[ \-]?)[0-9]{3}(?P=s)[0-9]{3}"),
        "flags": ["IGNORECASE"], "validator": "bc-phn-mod11", "anchored": True,
        "source": "BC Ministry of Health, Vol 4B v3.7 pp 37-38: ten digits, the first 9, a modulus 11 check "
                  "(read 2026-11-15)"},
    "mbi": {
        "pattern": _BEFORE + r"([1-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9][0-9](?P<s>-?)[AC-HJKMNP-RT-Y]"
                             r"[AC-HJKMNP-RT-Y0-9][0-9](?P=s)[AC-HJKMNP-RT-Y]{2}[0-9]{2})" + _AFTER,
        "flags": [], "validator": "mbi-format", "anchored": False,
        "source": "CMS, the MBI format specification and Understanding the MBI: eleven characters, upper case, "
                  "no S, L, O, I, B or Z, no check digit; printed 4-3-4 with hyphens that are not part of it "
                  "(read 2026-11-15)"},
    "mrn": {
        "pattern": _anchored(r"mrn|medical\s+record" + _NUMBER + r"|med\.?\s*rec(?:ord)?\.?"
                             r"|patient\s+(?:id|identifier|number|no\.?|num\.?|#)"
                             r"|hospital\s+(?:number|no\.?|num\.?)",
                             r"[0-9]{2,6}(?:-[0-9]{2,6}){1,3}|[A-Za-z]{0,3}[0-9]{5,15}"),
        "flags": ["IGNORECASE"], "validator": "mrn-digits", "anchored": True,
        "source": "No standard format exists (HL7 v2 CX, identifier type MR, assigned by each facility): five to "
                  "fifteen digits as one token, optionally after up to three letters, or digit groups joined by "
                  "hyphens, behind an anchor word. A space never joins MRN groups: it would let the value run "
                  "into a card or a phone written after it (L64 rework 1, RW2). No `chart` anchor: a chart number "
                  "is as often a sales chart's as a patient's (L64 rework 2, RW9). No `MR#` anchor: `MR #12345` is as "
                  "often a merge request as a medical record (L64 rework 3, RW14)"},
}

# ── the date of birth ────────────────────────────────────────────────────────
_MONTH = (r"(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?"
          r"|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)")
_DAY = r"(?:0?[1-9]|[12][0-9]|3[01])(?:st|nd|rd|th)?"
_NUMERIC_DATE = (r"[0-9]{1,2}(?P<d>[/.\-])[0-9]{1,2}(?P=d)(?:[0-9]{4}|[0-9]{2})"
                 r"|[0-9]{4}(?P<e>[/.\-])[0-9]{1,2}(?P=e)[0-9]{1,2}")
_TEXT_DATE = (_MONTH + r"\.?\s+" + _DAY + r",?\s+[0-9]{4}"
              r"|" + _DAY + r"\s+(?:of\s+)?" + _MONTH + r"\.?,?\s+[0-9]{4}"
              r"|[0-9]{1,2}-" + _MONTH + r"-(?:[0-9]{4}|[0-9]{2})")

#: The anchored date of birth: a form's anchor word, the same gap as the identifiers (plus "on"), a date, and no
#: digit after it. A date with no anchor is not read at all, which is what keeps appointment and policy dates out.
#: `born` and `born on` are not anchors (L64 rework 2, RW8): they read biographies and company histories as dates of
#: birth, so a date of birth in prose is not read.
DATE_OF_BIRTH = {
    "pattern": (_BEFORE + r"(?:date\s+of\s+birth|birth\s*date|d\.?\s?o\.?\s?b\.?)"
                r"[\s:=#(\-]{0,4}(?:(?:is|was|on)\s+)?"
                r"(" + _NUMERIC_DATE + r"|" + _TEXT_DATE + r")(?![0-9])"),
    "flags": ["IGNORECASE"], "validator": "calendar-date",
}


# ── the validators, by the name a ruleset records ────────────────────────────
def _digits(value: str) -> str:
    return "".join(ch for ch in value if "0" <= ch <= "9")


def _luhn(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def nhs_mod11(value: str) -> bool:
    d = _digits(value)
    if len(d) != 10:
        return False
    check = 11 - sum(int(c) * w for c, w in zip(d[:9], range(10, 1, -1))) % 11
    if check == 11:
        check = 0
    return check != 10 and check == int(d[9])


def npi_luhn_80840(value: str) -> bool:
    d = _digits(value)
    return len(d) == 10 and d[0] in "12" and _luhn("80840" + d)


def dea_check(value: str) -> bool:
    letters = value[:2]
    d = _digits(value[2:])
    if len(value) != 9 or not letters.isascii() or not letters.isalpha() or len(d) != 7:
        return False
    n = [int(c) for c in d]
    return (n[0] + n[2] + n[4] + 2 * (n[1] + n[3] + n[5])) % 10 == n[6]


def au_medicare_weights(value: str) -> bool:
    d = _digits(value)
    if len(d) not in (10, 11) or d[0] not in "23456" or d[9] == "0":
        return False
    if len(d) == 11 and d[10] == "0":
        return False
    return sum(int(c) * w for c, w in zip(d[:8], (1, 3, 7, 9, 1, 3, 7, 9))) % 10 == int(d[8])


def ihi_luhn_800360(value: str) -> bool:
    d = _digits(value)
    return len(d) == 16 and d.startswith("800360") and _luhn(d)


def ontario_luhn(value: str) -> bool:
    d = _digits(value)
    return len(d) == 10 and d[0] != "0" and _luhn(d)


def bc_phn_mod11(value: str) -> bool:
    d = _digits(value)
    if len(d) != 10 or d[0] != "9":
        return False
    total = sum(int(c) * w % 11 for c, w in zip(d[1:9], (2, 4, 8, 5, 10, 9, 7, 3)))
    check = 11 - total % 11
    return check < 10 and check == int(d[9])


_MBI_FULL = re.compile(r"[1-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9][0-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9][0-9]"
                       r"[AC-HJKMNP-RT-Y]{2}[0-9]{2}")


def mbi_format(value: str) -> bool:
    return bool(_MBI_FULL.fullmatch(value.replace("-", "")))


def mrn_digits(value: str) -> bool:
    d = _digits(value)
    return 5 <= len(d) <= 15 and set(d) != {"0"}


_MONTHS = {"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6, "jul": 7, "aug": 8, "sep": 9,
           "oct": 10, "nov": 11, "dec": 12}
_DAYS = (31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
_LETTERS = re.compile(r"[A-Za-z]+")
_NUMBERS = re.compile(r"[0-9]+")


def _real(year: str, month: int, day: int) -> bool:
    if not 1 <= month <= 12 or day < 1:
        return False
    y = int(year)
    if len(year) == 4:
        leap = y % 4 == 0 and (y % 100 != 0 or y % 400 == 0)
    else:
        leap = y % 4 == 0                  # a two-digit year names no century; either reading may be leap
    return day <= (29 if month == 2 and leap else _DAYS[month - 1])


def calendar_date(value: str) -> bool:
    """A real calendar date, in either the month/day or the day/month reading when the value is numeric."""
    numbers = _NUMBERS.findall(value)
    words = [w.lower() for w in _LETTERS.findall(value)
             if w.lower() not in ("st", "nd", "rd", "th", "of")]
    if words:
        month = _MONTHS.get(words[0][:3])
        if month is None or len(numbers) != 2:
            return False
        day, year = (numbers[0], numbers[1]) if len(numbers[1]) in (2, 4) and len(numbers[0]) <= 2 \
            else (numbers[1], numbers[0])
        return len(day) <= 2 and len(year) in (2, 4) and _real(year, month, int(day))
    if len(numbers) != 3:
        return False
    if len(numbers[0]) == 4:
        return _real(numbers[0], int(numbers[1]), int(numbers[2]))
    a, b, year = int(numbers[0]), int(numbers[1]), numbers[2]
    return _real(year, a, b) or _real(year, b, a)


#: Every validator name a ruleset can record for a health detector, and what it means. NEVER REDEFINED: a changed
#: rule is a new name (see the module docstring).
VALIDATORS = {
    "nhs-mod11": nhs_mod11,
    "npi-luhn-80840": npi_luhn_80840,
    "dea-check": dea_check,
    "au-medicare-weights": au_medicare_weights,
    "ihi-luhn-800360": ihi_luhn_800360,
    "ontario-luhn": ontario_luhn,
    "bc-phn-mod11": bc_phn_mod11,
    "mbi-format": mbi_format,
    "mrn-digits": mrn_digits,
    "calendar-date": calendar_date,
}

_FLAGS = {"IGNORECASE": re.IGNORECASE}


def compile_entry(entry: dict) -> "re.Pattern[str]":
    flags = 0
    for name in entry.get("flags", ()):
        flags |= _FLAGS[name]
    return re.compile(entry["pattern"], flags)


#: The live patterns, compiled once.
COMPILED = {name: compile_entry(entry) for name, entry in FORMATS.items()}
DOB_RE = compile_entry(DATE_OF_BIRTH)

#: R1 (Amendment 1): the unanchored formats (MBI, IHI) over 100 000 random 11-character upper-case alphanumeric
#: tokens and 100 000 random 16-digit numbers, seeded (`random.Random(64)`), as
#: `test_l64_health.test_the_unanchored_formats_rate_on_random_tokens_is_the_stated_one` measures them. Measured
#: 2026-11-16: the MBI shape matched 15 of the random tokens (about 0.015%; the positional rule alone predicts
#: about 10) and the IHI none of the random numbers. On every EXISTING benign population (the injection corpus,
#: the guard probes, the identifier corpora's placeholders, phone shapes, digests, UUIDs and hyphenated ids) both
#: fired on nothing, which is R1's bar for shipping unanchored.
R1_RANDOM_HITS = (15, 0)
