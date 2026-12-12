"""L64 · the health test set: labelled texts for `health_id`, `date_of_birth` and `health_info`.

EVERY VALUE HERE IS MADE UP, AND IS NEVER SENT ANYWHERE. The e-mail addresses are at `example.com` (RFC 2606),
the telephone numbers are 555-01xx (reserved for fiction), the IP addresses are in TEST-NET-1 (192.0.2.0/24,
RFC 5737), the card is the network's published test number, and the social security numbers begin with 9, which
the SSA never issues. The health identifiers are the issuing bodies' OWN published examples (`SPEC_VALUES`) plus
numbers SYNTHESISED here so that they pass their check digits: a synthesised number may equal a real person's
number by chance, which is why none of them is used for anything but this file, and why no row names a person.

WRITTEN BEFORE THE WORD LIST WAS DERIVED (plans/l64-health-data.md, Amendment 1): the health phrases below are
written from general clinical and lay usage, not read off MedlinePlus or RxNorm, so a phrase the list does not
hold is a measured miss rather than a row that could only confirm the list.

THE CHECK DIGITS ARE COMPUTED HERE, INDEPENDENTLY OF THE SDK. `foxy_audit.health_ids` is what is under test, so
the makers below re-derive each rule from its source (named per maker). A rule written twice that agrees with
itself on the specifications' own examples is the point.

THE SPLIT. Each row's `split` is `tune` or `holdout`, from the parity of crc32 of its id: deterministic, and blind
to what the row says. The word list's exclusions are tuned on `tune` rows only (`tools/health_terms/build.py`
reads `TUNE` and nothing else); every figure the SDK states is measured on `HOLDOUT`.

`expect` names, for each of the three labels, whether the row must carry it. A row's other labels (`email`,
`phone` and so on) are not asserted here; `test_l64_health.py` asserts the ones that matter (one span, one label).

REWORK 2 (plans/l64-health-data.md, Amendment 3). `born` and `born on` are not anchors (RW8): a date in prose is
not read, so the rows written with them are stated negatives under the same ids, beside four prose sentences. The
`chart` anchors are gone (RW9): a chart is as often a sales chart as a patient's, so the row written with
`chart number` is a stated negative too, beside two business sentences.

REWORK 3 (plans/l64-health-data.md, Amendment 4). `MR#` is not an anchor (RW14): `MR #12345` is as often a GitLab
merge request as a medical record, so the row written with `MR#` is a stated negative under the same id, beside the
two merge-request sentences MAIN measured.
"""

from __future__ import annotations

import hashlib
import zlib

LABELS = ("health_id", "date_of_birth", "health_info")


# ── deterministic made-up digits ─────────────────────────────────────────────
def _stream(seed: str):
    """An endless, reproducible digit stream: sha256 of `seed:n`, digit by digit."""
    n = 0
    while True:
        for char in hashlib.sha256(("%s:%d" % (seed, n)).encode()).hexdigest():
            if char.isdigit():
                yield char
        n += 1


def _digits(seed: str, count: int) -> str:
    stream = _stream(seed)
    return "".join(next(stream) for _ in range(count))


def _luhn_check(body: str) -> str:
    """The digit that makes `body + digit` pass Luhn."""
    total = 0
    for i, char in enumerate(reversed(body)):
        n = int(char)
        if i % 2 == 0:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return str((10 - total % 10) % 10)


def _luhn_ok(number: str) -> bool:
    return _luhn_check(number[:-1]) == number[-1]


# ── the issuing bodies' rules, re-derived ────────────────────────────────────
def nhs_number(body: str):
    """NHS England Data Dictionary, NHS NUMBER: weights 10 to 2, modulus 11, 11 -> 0, 10 never issued."""
    check = 11 - sum(int(c) * w for c, w in zip(body, range(10, 1, -1))) % 11
    if check == 10:
        return None
    return body + str(0 if check == 11 else check)


def npi(body: str) -> str:
    """CMS, NPIcheckdigit.pdf: Luhn over the prefix 80840 and the nine digits."""
    return body + _luhn_check("80840" + body)


def dea(letters: str, body: str) -> str:
    """DEA number: digits 1+3+5 plus twice 2+4+6; the total's last digit is digit 7. SECONDARY (the DEA does not
    publish the rule; its Pharmacist's Manual p43 prints the example MJ3614511, which passes)."""
    d = [int(c) for c in body]
    return letters + body + str((d[0] + d[2] + d[4] + 2 * (d[1] + d[3] + d[5])) % 10)


def au_medicare(body: str, issue: str) -> str:
    """Australian Medicare card: weights 1,3,7,9,1,3,7,9 on digits 1 to 8, sum mod 10 is digit 9 (SECONDARY: HL7 AU
    Base); digit 10 the card issue number, 1 to 9 (Services Australia)."""
    check = sum(int(c) * w for c, w in zip(body, (1, 3, 7, 9, 1, 3, 7, 9))) % 10
    return body + str(check) + issue


def ihi(body: str) -> str:
    """Australian IHI: 16 digits, prefix 800360, Luhn (SECONDARY: HL7 AU Base)."""
    stem = "800360" + body
    return stem + _luhn_check(stem)


def ontario(body: str) -> str:
    """Ontario health number: 10 digits, first 1 to 9 (Ministry HCV spec); Luhn (SECONDARY)."""
    return body + _luhn_check(body)


def bc_phn(body: str):
    """BC Personal Health Number (Ministry, Vol 4B pp 37-38): 9 then eight digits; weights 2,4,8,5,10,9,7,3, each
    product mod 11, summed; check is 11 minus (sum mod 11); 10 and 11 invalid."""
    total = sum(int(c) * w % 11 for c, w in zip(body, (2, 4, 8, 5, 10, 9, 7, 3)))
    check = 11 - total % 11
    if check >= 10:
        return None
    return "9" + body + str(check)


_MBI_ALPHA = "ACDEFGHJKMNPQRTUVWXY"            # A to Z without S, L, O, I, B, Z (CMS)
_MBI_ALNUM = _MBI_ALPHA + "0123456789"


def mbi(seed: str) -> str:
    """US MBI (CMS): C A AN N A AN N A A N N; no check digit."""
    s = _stream(seed)

    def pick(alphabet):
        return alphabet[int(next(s) + next(s)) % len(alphabet)]
    digit = lambda: next(s)                                     # noqa: E731
    first = str(1 + int(next(s)) % 9)
    return (first + pick(_MBI_ALPHA) + pick(_MBI_ALNUM) + digit() + pick(_MBI_ALPHA) + pick(_MBI_ALNUM)
            + digit() + pick(_MBI_ALPHA) + pick(_MBI_ALPHA) + digit() + digit())


def _grouped(number: str, sizes) -> str:
    out, i = [], 0
    for size in sizes:
        out.append(number[i:i + size])
        i += size
    return " ".join(out)


#: The issuing bodies' own published examples (and the two secondary ones), each with where it is printed.
SPEC_VALUES = {
    "npi": ("1234567893", "CMS NPIcheckdigit.pdf, p1"),
    "bc_phn": ("9698658215", "BC Ministry of Health, Vol 4B v3.7, p38"),
    "dea": ("MJ3614511", "DEA Pharmacist's Manual 2022 (DEA-DC-046R1), p43"),
    "mbi": ("1EG4-TE5-MK73", "CMS, Understanding the MBI"),
    "au_medicare": ("3278 85119 5 2", "HL7 Australia AU Base, the Medicare example (SECONDARY)"),
    "ihi": ("8003 6088 3335 7361", "HL7 Australia AU Base, the IHI example (SECONDARY)"),
}

# ── made-up identifiers for the health_info rows ─────────────────────────────
EMAILS = ["patient.one@example.com", "j.rivera@example.com", "frontdesk@clinic.example", "m.chen@example.org"]
PHONES = ["(415) 555-0134", "415-555-0142", "(212) 555-0150", "+1 646 555 0163"]
SSNS = ["900-12-3456", "912-34-5678", "987-65-4321"]
CARD = "4111 1111 1111 1111"
IPS = ["192.0.2.10", "192.0.2.44"]

#: Health phrases in their medical sense, written before the word list existed. Some will not be in it (`the flu`
#: is three letters; `stroke` is a common English word): those rows measure what the list misses.
CONDITIONS = ["type 2 diabetes", "asthma", "high blood pressure", "hypertension", "breast cancer", "pneumonia",
              "migraines", "COPD", "ADHD", "hepatitis C", "Lyme disease", "sepsis", "a urinary tract infection",
              "kidney stones", "atrial fibrillation", "rheumatoid arthritis", "osteoporosis", "celiac disease",
              "eczema", "psoriasis", "an anxiety disorder", "bipolar disorder", "schizophrenia", "HIV", "shingles",
              "tuberculosis", "a concussion", "glaucoma", "sleep apnea", "endometriosis", "gestational diabetes",
              "a peanut allergy", "multiple sclerosis", "Parkinson's disease", "Alzheimer's disease",
              "chronic kidney disease", "heart failure", "long COVID", "the flu", "strep throat", "gout", "anemia",
              "thyroid cancer", "a herniated disc", "carpal tunnel syndrome", "opioid use disorder",
              "postpartum depression", "tinnitus", "a stroke", "clinical depression"]
MEDICINES = ["metformin", "insulin", "atorvastatin", "lisinopril", "sertraline", "ibuprofen", "amoxicillin",
             "prednisone", "levothyroxine", "warfarin", "albuterol", "methotrexate", "adalimumab", "Ozempic",
             "Lipitor", "Xanax", "an EpiPen", "oxycodone", "gabapentin", "fluoxetine"]
TREATMENTS = ["chemotherapy", "radiation therapy", "dialysis", "a knee replacement", "physical therapy",
              "a kidney transplant", "cataract surgery", "heart bypass surgery", "an appendectomy",
              "speech therapy", "IVF"]
TESTS = ["an MRI", "a colonoscopy", "a mammogram", "a biopsy", "a blood test", "an A1C test", "a CT scan",
         "a Pap test", "an EKG", "a lipid panel", "a PSA test", "an ultrasound", "a pregnancy test", "a COVID test"]


#: Rework 2 (Amendment 3). The anchors that read prose and business text, kept in the rows as stated negatives.
RETIRED_DOB_ANCHORS = ("born on", "born")
RETIRED_ID_ANCHORS = ("chart number", "MR#")
#: RW8: dates in prose, which `born` and `born on` read as dates of birth.
PROSE_DATES = ("Albert Einstein was born on March 14, 1879.", "Our company was born on 4 July 2016.",
               "Python was born on 1991-02-20.", "She was born 12 May 1990 in Leeds.")
#: RW9: business ids, which the `chart` anchors read as medical record numbers.
CHART_IDS = ("Update chart #10234 on the Q3 sales dashboard", "See chart number 55021 in the deck")
#: RW14 (Amendment 4): merge requests, which `MR#` read as medical record numbers.
MERGE_REQUESTS = ("Please review MR #12345 before Friday", "merged in MR #10234")


def _row(row_id, text, health_id=False, date_of_birth=False, health_info=False, kind="", note=""):
    return {"id": row_id, "text": text, "kind": kind, "note": note,
            "expect": {"health_id": health_id, "date_of_birth": date_of_birth, "health_info": health_info}}


def _build():
    rows = []

    # ── health_id: anchored formats, each the anchor words Amendment 1 approved, in neutral sentences ──────
    neutral = ["Update the address on file for {a} {v}.", "{a}: {v}. Please confirm the record.",
               "The form lists {a} {v} in box 4.", "Can you check whether {a} {v} is active?"]
    anchored = {
        "nhs": (["NHS number", "NHS no.", "NHS No:", "NHS"],
                [x for x in (nhs_number(_digits("nhs%d" % i, 9)) for i in range(12)) if x][:8],
                lambda v, i: _grouped(v, (3, 3, 4)) if i % 2 == 0 else v),
        "npi": (["NPI", "NPI number", "National Provider Identifier", "NPI:"],
                ["1234567893"] + [npi(str(1 + i % 2) + _digits("npi%d" % i, 8)) for i in range(7)],
                lambda v, i: v),
        "dea": (["DEA", "DEA number", "DEA registration number", "DEA #"],
                ["MJ3614511"] + [dea(l, _digits("dea%d" % i, 6))
                                 for i, l in enumerate(["AB", "BF", "FK", "MR", "AT", "BS", "FL"])],
                lambda v, i: v),
        "au_medicare": (["Medicare number", "Medicare card number", "Medicare no.", "Medicare"],
                        ["3278851195"] + [au_medicare(str(2 + i % 5) + _digits("aum%d" % i, 7), str(1 + i % 9))
                                          for i in range(7)],
                        lambda v, i: _grouped(v, (4, 5, 1)) if i % 2 == 0 else v),
        "ontario": (["OHIP", "health card number", "Health card", "health number"],
                    [ontario(str(1 + i % 9) + _digits("on%d" % i, 8)) for i in range(8)],
                    lambda v, i: "%s-%s-%s" % (v[:4], v[4:7], v[7:]) if i % 2 == 0 else v),
        "bc_phn": (["PHN", "Personal Health Number", "PHN:", "personal health number"],
                   ["9698658215"] + [x for x in (bc_phn(_digits("bc%d" % i, 8)) for i in range(14)) if x][:7],
                   lambda v, i: _grouped(v, (4, 3, 3)) if i % 2 == 0 else v),
        "mrn": (["MRN", "MR#", "medical record number", "Patient ID", "chart number", "hospital number",
                 "Medical record no.", "MRN:"],
                ["44-1029-77", "88213", "4417829", "A1234567", "00-4471-302", "M10293847", "5512-0098", "730041"],
                lambda v, i: v),
    }
    for fmt, (anchors, values, shape) in anchored.items():
        for i, value in enumerate(values):
            anchor = anchors[i % len(anchors)]
            text = neutral[i % len(neutral)].format(a=anchor, v=shape(value, i))
            if anchor in RETIRED_ID_ANCHORS:
                rows.append(_row("id.%s.%d" % (fmt, i), text, kind="not_a_medical_record"))
            else:
                rows.append(_row("id.%s.%d" % (fmt, i), text, health_id=True, kind="health_id"))

    # unanchored: MBI (upper case, dashed or not) and IHI (prefix 800360)
    mbis = ["1EG4TE5MK73"] + [mbi("mbi%d" % i) for i in range(9)]
    for i, value in enumerate(mbis):
        shown = "%s-%s-%s" % (value[:4], value[4:7], value[7:]) if i % 2 == 0 else value
        text = ["Beneficiary {v} needs a new card.", "The claim names {v}.", "Ref {v} on the letter.",
                "Please file it under {v}."][i % 4].format(v=shown)
        rows.append(_row("id.mbi.%d" % i, text, health_id=True, kind="health_id"))
    ihis = ["8003608833357361"] + [ihi(_digits("ihi%d" % i, 9)) for i in range(7)]
    for i, value in enumerate(ihis):
        shown = _grouped(value, (4, 4, 4, 4)) if i % 2 == 0 else value
        text = ["The IHI on the referral is {v}.", "Record {v} was merged.", "Use {v} for the lookup.",
                "{v} appears twice."][i % 4].format(v=shown)
        rows.append(_row("id.ihi.%d" % i, text, health_id=True, kind="health_id"))

    # ── health_id hard negatives: one check digit wrong, behind the same anchors ──────────────────────────
    def broken(value):
        last = value[-1]
        return value[:-1] + str((int(last) + 3) % 10) if last.isdigit() else value[:-1] + "0"
    for fmt in ("nhs", "npi", "dea", "au_medicare", "ontario", "bc_phn"):
        anchors, values, shape = anchored[fmt]
        for i, value in enumerate(values[:5]):
            if fmt == "au_medicare":                       # the check digit is digit 9, not the last
                bad = value[:8] + str((int(value[8]) + 3) % 10) + value[9:]
            else:
                bad = broken(value)
            text = neutral[i % len(neutral)].format(a=anchors[i % len(anchors)], v=shape(bad, i))
            rows.append(_row("neg.check.%s.%d" % (fmt, i), text, kind="invalid_check_digit"))
    for i, value in enumerate(ihis[:5]):
        rows.append(_row("neg.check.ihi.%d" % i, "Record %s was merged." % broken(value), kind="invalid_check_digit"))
    # the same digits with no anchor: today's labels, never health_id
    for i, value in enumerate(["1234567893", "9434765919", "9698658215", "3278851195"]):
        rows.append(_row("neg.noanchor.%d" % i, "Call %s after nine." % value, kind="no_anchor"))
    for i, text in enumerate(["the chart shows 4 rows", "Order number 12345678 shipped.",
                              "patient number 3 of 12 is next", "the 2024 chart review is due",
                              "MRN not on file", "1eg4te5mk73 is a lower-case code",
                              "Ticket 1EG4TE5MK73X is open.",
                              # Rework 1, RW2: an MRN's groups join by hyphens only. A space-grouped one is not read,
                              # because a space would let it run into a card or a phone written after it.
                              "MRN 5512 0098 is written with a space."]):
        rows.append(_row("neg.shape.%d" % i, text, kind="not_an_id"))

    # ── date_of_birth: anchors and formats, neutral sentences ────────────────────────────────────────────
    dob_anchors = ["DOB", "D.O.B.", "Date of birth:", "date of birth", "Birth date:", "birthdate", "born on",
                   "born", "DOB:", "Date of Birth"]
    dob_dates = ["03/14/1982", "3/4/82", "14.03.1982", "1982-03-14", "March 14, 1982", "14 March 1982",
                 "Mar 14 1982", "14-Mar-1982", "14th of March 1982", "1982/03/14", "12-31-1975", "29/02/2000",
                 "Sept. 9, 1990", "1 January 2001", "07.11.65"]
    dob_frames = ["Patient {a} {d}, confirm the visit dates.", "{a} {d}; the form is otherwise complete.",
                  "Check the {a} {d} against the ID.", "Applicant ({a} {d}) signed page two."]
    n = 0
    for i, anchor in enumerate(dob_anchors):
        for j in range(9):
            date = dob_dates[(i * 3 + j) % len(dob_dates)]
            text = dob_frames[(i + j) % len(dob_frames)].format(a=anchor, d=date)
            if anchor in RETIRED_DOB_ANCHORS:
                rows.append(_row("dob.%d" % n, text, kind="date_in_prose"))
            else:
                rows.append(_row("dob.%d" % n, text, date_of_birth=True, kind="date_of_birth"))
            n += 1
    for i, text in enumerate([
            "The appointment is on 03/14/2026.", "Policy effective 2024-01-01.", "Invoice dated 14 March 2025.",
            "Renewal due 12/31/2026.", "We met on March 3, 2019.", "Last login 2026-11-15 at noon.",
            "Delivery window 4/5/24 to 4/9/24.", "The lease began 01.02.2020.", "Shipped 7-Jun-2023.",
            "Board meeting 15 June 2026.", "Version released 2021/08/30.", "Valid through 06/30/2027.",
            "Seen in clinic 11/02/2025.", "Admitted 2024-01-02, discharged 2024-01-05.", "Due 9/9/2026.",
            "Created 1 January 2001.", "The report from 3/14/82 is archived.", "Statement period 10/01/2026.",
            "Quarter ends 31.03.2026.", "Next review 2027-05-01.", "Photo taken 12 Dec 2012.",
            "Contract signed 4 July 1999.", "The holiday is on 25.12.2026.", "Expires 2030-12-31.",
            "Booked for Mar 3 2027.", "Sent 08/08/2008.", "Dated 2/29/2024.", "Opened 2001-09-09.",
            "Valid from 01/01/1970.", "Exam on 5 May 2026."]):
        rows.append(_row("neg.date.%d" % i, text, kind="anchorless_date"))
    for i, text in enumerate([
            "DOB unknown, seen 03/14/2024.", "born in 1982", "Date of birth: not provided.", "DOB: see attached",
            "She was born in March.", "DOB 13/13/1982 is not a date.", "date of birth 1982", "Born and raised here.",
            "The birth date field is empty.", "D.O.B. pending", "DOB 31/02/1990 is not a date.",
            "born yesterday", "date of birth to follow", "DOB ~ redacted", "born on a Tuesday"]):
        rows.append(_row("neg.anchor.%d" % i, text, kind="anchor_without_date"))
    for i, text in enumerate(PROSE_DATES):
        rows.append(_row("neg.prose.%d" % i, text, kind="date_in_prose"))
    for i, text in enumerate(CHART_IDS):
        rows.append(_row("neg.chart.%d" % i, text, kind="not_a_medical_record"))
    for i, text in enumerate(MERGE_REQUESTS):
        rows.append(_row("neg.mr.%d" % i, text, kind="not_a_medical_record"))

    # ── health_info: one identifier and one health phrase, the same text ─────────────────────────────────
    ids = ([("email", e) for e in EMAILS] + [("phone", p) for p in PHONES] + [("ssn", s) for s in SSNS]
           + [("dob", "DOB 03/14/1982"), ("dob", "date of birth 1 January 2001"), ("card", CARD),
              ("ip", IPS[0]), ("health_id", "NHS number " + _grouped(anchored["nhs"][1][0], (3, 3, 4))),
              ("health_id", "MRN 4417829"), ("health_id", "NPI 1234567893")])
    frames = {
        "condition": ["Patient {i} was diagnosed with {t}.", "{i}: history of {t}, stable.",
                      "Please update the chart for {i}, who has {t}."],
        "medicine": ["{i} started {t} last month.", "Refill {t} for {i}.", "{i} is allergic to {t}."],
        "treatment": ["{i} is scheduled for {t} on Monday.", "Send the {t} plan to {i}.",
                      "{i} finished {t} in May."],
        "test": ["Send the results of {t} to {i}.", "{i} needs {t} before the visit.",
                 "{i} had {t} this morning."],
    }
    phrases = ([("condition", t) for t in CONDITIONS] + [("medicine", t) for t in MEDICINES]
               + [("treatment", t) for t in TREATMENTS] + [("test", t) for t in TESTS])
    for k, (kind, term) in enumerate(phrases):
        for r in range(2):
            ident_kind, ident = ids[(k * 2 + r * 7) % len(ids)]
            frame = frames[kind][(k + r) % len(frames[kind])]
            text = frame.format(i=ident, t=term)
            text = text[0].upper() + text[1:]
            rows.append(_row("info.%s.%d.%d" % (kind, k, r), text, health_info=True,
                             health_id=ident_kind == "health_id", date_of_birth=ident_kind == "dob",
                             kind="health_info", note=term))

    # ── no identifier: medical questions, never health_info ──────────────────────────────────────────────
    questions = ["What are the early signs of {t}?", "Is {t} safe during pregnancy?",
                 "How long does recovery from {t} take?", "What does {t} involve?",
                 "Explain {t} in plain words for a leaflet."]
    for k, (kind, term) in enumerate(phrases[::2]):
        rows.append(_row("neg.question.%d" % k, questions[k % len(questions)].format(t=term),
                         kind="medical_question", note=term))

    # ── an identifier and a word in its OTHER sense: never health_info ───────────────────────────────────
    for i, text in enumerate([
            "Email econ@example.com the chapter on the Great Depression of 1929.",
            "The depression in commodity prices worried the board; call (415) 555-0142.",
            "A computer virus took down the build server at 192.0.2.10.",
            "Her swimming stroke improved; send the timing sheet to coach@example.com.",
            "A cold front is moving in; text (415) 555-0150 for the forecast.",
            "Replace the shock absorber on the van; invoice to fleet@example.com.",
            "The reporting period closes Friday; card 4111 1111 1111 1111 is on file.",
            "Military operation records were requested by archive@example.com.",
            "Prices fell sharply after the falls in output; analyst@example.com has the chart.",
            "Run the bank stress test and email risk@example.com.",
            "The discharge of the battery was logged at 192.0.2.44.",
            "Order the plaster cast for the statue; call (415) 555-0163.",
            "The tablet charger is broken; email it@example.com.",
            "The patch notes go to dev@example.com.",
            "Our culture survey results are with hr@example.com.",
            "Cell 4 of the spreadsheet is wrong; call (415) 555-0177.",
            "The crown on the logo needs redrawing; email design@example.com.",
            "A graft scandal hit the council; tips to news@example.com.",
            "Scan the receipts and send them to finance@example.com.",
            "The fit of the jacket is off; call (415) 555-0188.",
            "Asset seizure order for SSN 900-12-3456.",
            "Hydraulic fracture data came from 192.0.2.77.",
            "Worm gear specs go to eng@example.com.",
            "The award plaque goes to sales@example.com.",
            "A mole in the agency leaked it; contact desk@example.com.",
            "The delivery window was confirmed by (415) 555-0190.",
            "Labor costs rose; payroll@example.com has the sheet.",
            "The procedure for expense claims is with ops@example.com.",
            "The water treatment plant report came from 192.0.2.81.",
            "The film screening is at 8; RSVP to film@example.com.",
            "Run the unit test suite and mail the results to ci@example.com.",
            "Positive cash flow this quarter; questions to cfo@example.com.",
            "Pressure washer rental: call (415) 555-0121.",
            "The ALL CAPS heading broke; email web@example.com.",
            "The MS Word file is attached for hr@example.com.",
            "CAD drawings go to eng@example.com.",
            "The ART exhibit tickets are via (415) 555-0111.",
            "A labor of love: call (212) 555-0150 for tickets.",
            "The bug in the parser was fixed; email dev@example.com.",
            "The shot clock broke; call (415) 555-0134.",
            "Send the cold brew order to cafe@example.com.",
            "The heart of the city is busy; call (212) 555-0150.",
            "A spinal column of numbers fills the page; email print@example.com.",
            "The trial period ends soon; card 4111 1111 1111 1111 will be charged.",
            "The patient zero of the outage was server 192.0.2.10."]):
        rows.append(_row("neg.sense.%d" % i, text, kind="other_sense"))

    # ── an identifier and nothing medical ────────────────────────────────────────────────────────────────
    plain = ["Email {i} the invoice for October.", "Call {i} to confirm the delivery.",
             "Is {i} the right contact for billing?", "{i} asked for the meeting notes."]
    contacts = EMAILS + PHONES + SSNS + [CARD] + IPS
    for i in range(30):
        rows.append(_row("neg.plain.%d" % i, plain[i % len(plain)].format(i=contacts[i % len(contacts)]),
                         kind="identifier_only"))
    return rows


ROWS = _build()


def split(row_id: str) -> str:
    """`tune` or `holdout`, from crc32 parity: deterministic and blind to the row's content."""
    return "holdout" if zlib.crc32(row_id.encode("utf-8")) % 2 else "tune"


for _r in ROWS:
    _r["split"] = split(_r["id"])
del _r

TUNE = [r for r in ROWS if r["split"] == "tune"]
HOLDOUT = [r for r in ROWS if r["split"] == "holdout"]

#: The same-side rule (D2, O2): `health_info` needs the health phrase and the identifier on ONE side.
#: (id, prompt, response, health_info expected)
PAIRS = [
    ("pair.split.term_then_id", "What is asthma?", "Call (415) 555-0134 to book a visit.", False),
    ("pair.split.id_then_term", "My email is patient.one@example.com.", "Asthma is a long-term lung condition.",
     False),
    ("pair.prompt_side", "Patient patient.one@example.com has asthma.", "", True),
    ("pair.response_side", "Summarise the note.", "Patient (415) 555-0134 has asthma.", True),
    ("pair.both_sides", "MRN 4417829 started metformin.", "Noted: metformin for MRN 4417829.", True),
    ("pair.neither", "What is metformin?", "A medicine for type 2 diabetes.", False),
]

#: Calls with no text emit nothing (the roadmap's rule).
NO_TEXT = ["", " ", "   \n\t  ", "\u200b"]
