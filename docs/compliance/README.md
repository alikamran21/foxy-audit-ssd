# docs/compliance — the regime crosswalk

Phases **C0**, **C0b** and **C2** of `foxy-extras/done/compliance-program.md`.
Written 2026-09-01 against `origin/main` at **`01e87ad`** (C0) and **`e7e1919`**
(C0b and C2). The three YAML files carry `meta.verified_against: 4466996`, re-stamped
2026-09-02 by the C1-SYNC pass that carried C1, C3a and C3b into them.

**C2-HARDEN (2026-09-02) deliberately did not move that stamp**, and for once the
reason is a measurement rather than a caution: `git diff --stat 4466996 81510ac --
foxy-sale-page/ foxy-dashboard/` is **empty**. The surfaces are byte-identical at
both SHAs, so every line number and every pin in these files is as true at one as
at the other, and moving the stamp would assert a re-read of 100 rows nobody did.

| File | What it is |
|---|---|
| [`crosswalk.yaml`](crosswalk.yaml) | Every regulatory clause we intend to speak to, the Foxy control that answers it, the evidence a third party could inspect, and an honest status. **110 rows across 15 regimes.** Its `surface_claims` also **pin
the text** of every claim at its recorded line, not only the coordinates. |
| [`claims.yaml`](claims.yaml) | **C2.** Every compliance claim on every customer-facing surface, each with a verdict and a crosswalk row that backs it — plus the claims C2 deleted, each pinning a pattern that must never come back. |
| [`auditor-questions.yaml`](auditor-questions.yaml) | **C3a.** The questions a third party actually asks, each derived from crosswalk rows, with an honest verdict on whether a customer could answer it TODAY: **39 questions: 5 `full`, 24 `partial`, 10 `no`.** Also the inverse check: which crosswalk rows no question reaches. |
| [`incident-response.md`](incident-response.md) | **C1 deliverable 6.** The breach-response plan. A duty table over **18 crosswalk rows across 12 regimes** — the highest-leverage single artefact in the programme (AQ-023) — plus what a Foxy breach actually exposes, roles for a two-person team, and a tabletop scenario. ⚠ Never exercised; until it is, it is a document, not a control. |
| [`breach-register.md`](breach-register.md) | **C1 deliverable 6.** The PIPEDA s. 10.3 register of *every* breach of security safeguards. **Empty, and empty is correct** — the duty has no trigger, so the register must exist on a day when nothing has happened. |
| [`not-applicable.md`](not-applicable.md) | Regimes and clauses that cannot bind Foxy, each with the reasoning. A register of *"we checked, and here is why not"*. |
| [`baa-customer-draft.md`](baa-customer-draft.md) | **Phase 3 item 1 = C1 deliverable 1.** ⚠ **DRAFT — NOT LEGALLY REVIEWED.** The customer-facing BAA, written against 45 CFR 164.504(e)(2), plus a 13-row signing checklist. Its §1 is the whole point: **a BAA with Google is not a BAA with customers**, and the two are never named without their counterparty. **No BAA exists** ([[#288]]) and this file does not change that. |
| [`dpa-customer-draft.md`](dpa-customer-draft.md) | **Phase 3 item 2 = C1 deliverable 3**, instrument half. ⚠ **DRAFT.** The Article 46 package the published `dpa.html` lacks — SCC module, annexes I–III derived from the code, UK and Swiss addenda. Covers **EEA/UK/CH → Qatar only**; the US and Singapore legs are different instruments with different counterparties. Its §1 records that `dpa.html` §11 and `privacy.html` §13 **contradict each other**. |
| [`transfer-impact-assessment.md`](transfer-impact-assessment.md) | **Phase 3 item 2 = C1 deliverable 3**, assessment half. ⚠ **DRAFT.** The TIA, **per destination — Qatar, Singapore, the United States**, each with its own conclusion. ⚠ **EDPB step 3 (third-country law) is deliberately blank**, and §2 says why: a TIA with step 3 blank does not support a transfer. |
| [`record-of-processing.md`](record-of-processing.md) | **Phase 3 item 3 = the RoPA half of C1 deliverable 6** — the breach-plan half shipped as `incident-response.md`. ⚠ **DRAFT.** GDPR Art. 30, both paragraphs. **Derived from the code, not from the Privacy Policy** — the table inventory comes from `EXPORT_SECTION_TABLES` / `EXPORT_EXCLUSIONS`, which a backend guard keeps complete. §5 records **six comparisons between the code and the published pages** — four findings, one precision note, and one agreement stated because the obvious reading of the policy is the wrong one. Each was recorded rather than resolved by the phase that wrote it; **the sharpest, [[#358]] — `login_events` kept plaintext sign-in data with no retention — was fixed 2026-09-12** and §5.1 is marked ✅ and kept rather than deleted. The other five stand, and the `marketing_leads` half of #358 is deliberately still open. Does **not** close `GDPR-004`. |
| [`data-residency.md`](data-residency.md) | **Phase 3 item 4 = C1 deliverable 5.** ⚠ **DRAFT.** **Two backup mechanisms that answer the residency question differently**: `deploy/backup.sh` never leaves Qatar; the GCP disk snapshots are in the **`eu` multi-region** (measured, 5/5). ⚠ *"They age out in 14 days"* is **conditional** — `KEEP_AUTO_SNAPSHOTS`, with two live counterexamples, ~9 and ~11 months old. |
| [`owner-checklist-inputs.md`](owner-checklist-inputs.md) | **Phase 3 item 5 — not a C1 deliverable of its own**; it supplies the inputs to **C1 deliverable 2** (the GCP BAA) and to checklist tasks D and C2. ⚠ **DRAFT · NOTHING SENT.** Texts and steps for the three owner-checklist rows an executor can prepare — **D** (the Payoneer DPA request), **C3** (the Google HIPAA BAA request) and **C2** (Essential Contacts). The checklist itself is in the vault, has eight rows, and is `☐` on all eight. |
| [`controls.yaml`](controls.yaml) | **C4.** The same programme organised by CONTROL rather than by clause: what Foxy DOES, and whether a record of it accumulates without anyone remembering. **22 controls, 8 implemented / 5 partial / 9 not-started**, every tally derived by parsing and recounted by the guard. Graded harshly on purpose: a script nobody runs is `not-started`. |
| [`readiness.md`](readiness.md) | **C4.** The SOC 2 readiness assessment, per criterion and per control. Zero `met`, and §2 is why that is the calibration rather than a shortfall. ⚠ Its prose is unguarded and §"What guards this document" says exactly which sentences are not. |
| [`scripts/collect_evidence.py`](scripts/collect_evidence.py) | **C4.** Four collectors — `ci-gates`, `wire-contract`, `migration-head`, `crosswalk-posture` — that READ and emit a dated JSON artefact. No socket, no database, no VM, and a refusal that raises rather than writing an artefact carrying a secret. Nothing schedules them; that is why `C-022` is `not-started`. |
| [`evidence/controls/`](evidence/controls/) | Where a collector's artefacts land, with [its own README](evidence/controls/README.md). Separate from `evidence/`, whose first line is *"# Sub-processor evidence"*: a control artefact filed beside `openai-dpa-<date>.pdf` would make that description false the day it landed. **It holds two artefacts: the logs of the 2026-10-13 and 2026-10-20 restore drills (`C-018`), the second of a sealed dump.** Nothing has been collected into it. |
| this file | How to read the crosswalk, and how to add a regime. |

⚠ **THE TWO PLANS NUMBER DIFFERENTLY, AND THE ROWS ABOVE GIVE BOTH.** Phase 3 of
`foxy-extras/done/compliance-program-v2.md` has five items;
**C1** of `foxy-extras/done/compliance-program.md` §C1 has six
deliverables — BAA **1**, GCP BAA **2**, DPA + Art. 46 **3**, sub-processor list
**4**, residency **5**, RoPA + breach plan **6**. They are not the same list and
they do not line up: C1 **4** shipped in Phase 2 (the roster, in `claims.yaml`),
C1 **6**'s breach half shipped as `incident-response.md`, and C1 **2** is an owner
task rather than an executor one. A row that gave only Phase 3's number would let
a reader tracking C1 conclude that C1 **6** is still outstanding.

**Three guards enforce this folder, and they do not all run in the same
suite.** All three fail the build. Two are under `tests/sale_page/` and run by
`pytest tests/sale_page -q`; the third is a backend integration test and runs by
`cd backend && python -m pytest tests/integration -q`.

* [`test_compliance_claims.py`](../../tests/sale_page/test_compliance_claims.py)
  — `claims.yaml` **and the machine-readable half of `crosswalk.yaml`**. Its
  module docstring carries the seven rules and the reason each one exists; three
  of the seven were added because a previous version of it passed a mutation it
  should have failed.
* [`test_c4_controls.py`](../../tests/sale_page/test_c4_controls.py) — **C4**,
  `controls.yaml` and `readiness.md`: nine rules over schema, citation
  resolution, no status stronger than the rows it cites, criterion numbers,
  derived tallies, the public SOC 2 position, and two over the collectors
  themselves — rule 7, each collector `reading`'s stated invariant held against
  the artefact that collector actually emits, and rule 8, the cross-module walk
  behind `sdk_emits_event_metadata_keys` exercised on shapes this repository does
  not contain; and rule 9 (#496), that a control whose record needs someone to
  remember it is `not-started`. The first guard over any artefact here other than
  `claims.yaml` and `crosswalk.yaml`.
* [`backend/tests/integration/test_passport_crosswalk.py`](../../backend/tests/integration/test_passport_crosswalk.py)
  — `crosswalk.yaml` again, from the other side. ⚠ **A DIFFERENT SUITE, AND
  `pytest tests/sale_page -q` DOES NOT RUN IT.** The backend image's build context
  is `backend/`, so this folder is not in the container and the Compliance
  Passport renders from `app.routers.passport._CROSSWALK_EVIDENCE`, a copy. This
  guard reconciles the copy against the file: every clause the Passport cites is
  a real row, still carries the status and requirement wording the Passport
  prints for it, and none is upgraded to `met`. So a crosswalk edit can turn
  **backend-integration** red while `pytest tests/sale_page -q` stays green — run
  both before pushing a change to `crosswalk.yaml`.

⚠ `incident-response.md`, `breach-register.md`, `auditor-questions.yaml`,
`not-applicable.md` **and all six Phase 3 legal drafts** are still
**unguarded**. Listing what is held makes the gap readable instead of leaving
it to be inferred from a directory listing.

⚠ **The six Phase 3 drafts carry `DRAFT — NOT LEGALLY REVIEWED` in the files
themselves**, not only in a commit message, and **no artefact in this folder
asserts that any instrument is executed** — because none is. `claims.yaml`'s
`baa_contractual` class has `approved_sentences: []` on purpose, so any BAA
sentence on any customer **surface** fails the build; `docs/compliance/` is not
a surface, which is why the drafts can live here and must stay here.

> ⚠ **A green run means "no false claim *of a registered class*", never "no false
> claims".** That is [[#295]]'s finding and it is a property of the design, not a
> defect in it: the guard's coverage equals this register's contents. Adding a
> class is therefore the only way to widen it, and both classes added on
> 2026-09-02 existed before the claim they guard was ever written.

> ⚠ **This is engineering research, not legal advice.** No row has been reviewed
> by a lawyer. Foxy is incorporated in Pakistan, the team is two people, and
> there is no legal budget yet — so this file exists to make the eventual legal
> engagement short, not to substitute for it.

---

## The architectural idea underneath it

From §3 of the plan: **stop modelling regimes as policies. Model data classes and
controls, and map regimes onto them.**

```
  DATA CLASSES        CONTROLS                 CROSSWALK
  (in the prompt)     (what Foxy does)         (clause satisfied)

  PHI ────────┐       hash chain ────┐         HIPAA 164.312(b) ───┐
  PII ────────┤       RLS isolation  ├────────▶ GDPR Art. 30 ──────┤
  special-cat ┤       BYOK / KEK     │         SOC 2 CC7.2 ────────┤
  financial ──┘       access review ─┘         PDPL Art. 19 ───────┤
                                               EU AI Act Art. 26(6)┘
```

One control answers many clauses. `chain.py` alone carries HIPAA-010, SOC2-014,
GDPR-005, EUAI-002, PCI-004 and ISO-006. That is the whole point: **adding PDPL
was a mapping exercise, not a feature.** Nothing was built for this phase.

It is also how the `policy="soc2"` category error gets fixed properly. `soc2`
cannot be a per-call check — SOC 2 is an organisational control regime and there
is nothing about a single prompt that is or is not SOC 2 compliant. In this file
SOC 2 is fourteen organisational controls mapped to evidence, which is what it
always was.

---

## How to read a row

```yaml
- id: HIPAA-010                     # stable; other phases cite these
  regime: HIPAA
  clause: "164.312(b)"              # VERIFIED, or the literal TBD
  requirement: "Audit controls — implement hardware, software and/or …"
  control: "Sequential per-org SHA-256 hash chain (backend/app/chain.py) …"
  evidence: "An export plus `python verifier/foxy_verify.py logs.json` …"
  status: partial
  source: "45 CFR 164.312, Cornell LII — https://… (fetched 2026-09-01)"
  notes: "…"
```

### `status`

| | Means |
|---|---|
| `met` | The requirement is discharged **and** a third party can inspect the evidence that says so. |
| `partial` | A real control exists and does real work, but it does not discharge the clause on its own, or no outsider can inspect it. |
| `gap` | No control, or a control that fails the clause. |
| `not-applicable` | The clause cannot bind Foxy. Every one of these carries its reasoning; see [`not-applicable.md`](not-applicable.md). |

### `control` vs `evidence` — the distinction the whole file turns on

- **`control`** is what Foxy *does*. It may name closed-source code.
- **`evidence`** is what an **outside party could obtain and inspect**: an export
  they can run the verifier over, a page they can read, a signed instrument, a
  CI record they are shown.

**A path into the private backend is not evidence.** `backend/app/rls.py` is a
control; nobody outside Foxy can look at it, so the row's evidence is `null`.
`verifier/foxy_verify.py` *is* evidence — it ships, it is dependency-free, and a
customer's auditor runs it without trusting us.

`evidence: null` is common here and is the honest answer. Do not fill it in with
a file path to make a row look better.

### A published commitment is a control, and it is never a `gap`

Added after [[#305]], which found `GDPR-006` and `HIPAA-017` citing the *same*
sentence of `privacy.html` §15 as their control and the *same* published policy
as their evidence, and grading it `partial` and `gap` respectively. Under the
definitions above only one of those can be right.

> **A published commitment is a control with inspectable evidence** — the
> sentence is on a page anyone can read without Foxy's cooperation — **so a row
> citing one is `partial`.** `gap` is for no control, or a control that *fails*
> the clause. **How much of a clause the commitment discharges is a `notes`
> question, never a `status` question.**

Grading the shortfall as `gap` throws away the fact that the commitment exists
and is enforceable against Foxy. The shortfall is still real and still has to be
written down — `HIPAA-017` discharges less of 45 CFR 164.410 (which wants a
60-day outer bound and a defined content set) than `GDPR-006` does of Art. 33(2)
(which wants "without undue delay", §15's exact words) — and that difference now
lives in both rows' `notes`, where it can be read rather than inferred from a
status word.

#### The six rows — resolved 2026-09-02, one clause at a time ([[#306]])

`HIPAA-017` (fixed by C1-SYNC), `SOC2-008`, `GDPR-009`, `KSA-005`, `UAE-006`,
`PCI-006`. They were not swept, and they did not all go the same way.

| row | clause | outcome |
|---|---|---|
| `SOC2-008` | SOC 2 CC9.2 | → `partial`. Its stated reason for `gap` was *"the hosting row says United States"*, which C2 corrected and rule 1 of the guard now holds corrected. A published, correct roster identifies vendors, which is CC9.2's first point of focus. **No vendor risk assessment exists for any provider** — that shortfall is the row's `notes`, not its status. |
| `PCI-006` | PCI DSS 12.8.1 | → `partial`, and the least ambiguous of the six. 12.8.1 asks for a maintained list of service providers with a description of each. That list exists, is published, and is now right. Not `met`: its completeness is asserted by us and inspectable by nobody, and 12.8.2–12.8.5 do not exist. |
| `KSA-005` | Saudi PDPL Art. 4 | → `partial`. It named a published §14 commitment plus export and deletion paths any customer can exercise, and then graded itself `gap`. That is the [[#305]] shape exactly. The missing Gulf bullet is the shortfall and stays in `notes`. |
| `UAE-006` | UAE PDPL Art. 13 | → `partial`. It said *"GAP, NOT PARTIAL"* in capitals and gave two reasons; **one of them shipped** (§13 now names Qatar). Half a reason is not the same reason. §8 and §13 discharge most of Art. 13's enumeration; §14's silence on the Gulf is what remains. |
| `GDPR-009` | GDPR Art. 46 | **stays `gap`. Its `evidence` went to `null` instead** — the status was right and the evidence field was wrong. |

**`GDPR-009` is the one that matters, because it marks the boundary of the rule
above, and the boundary is not obvious.**

> The [[#305]] rule holds **when the commitment is the thing the clause asks
> for.** Art. 33(2) asks a processor to notify without undue delay; a published
> promise to notify without undue delay *is* a partial discharge of it and is
> enforceable against Foxy. **Art. 46 does not ask anyone to promise a
> safeguard.** It permits a transfer only where the exporter *"has provided
> appropriate safeguards"* — an executed instrument, in place before the
> transfer. A promise to execute the SCCs is not a weak version of executed
> SCCs; it is a different kind of object, and the clause names the object. So
> the control **fails** the clause, which is `gap`.
>
> It follows that the published DPA is not evidence *for that row*. It is real
> evidence that Foxy made a commitment, and it is cited as such on the rows
> whose clauses ask for a commitment. **The test is the object the clause names,
> not whether a document is published.**

**The invariant is now guarded rather than described.**
`test_a_crosswalk_row_grades_consistently_with_its_evidence` fails the build on
*any* row that grades `gap` while naming evidence, or `met` while naming none —
and on any status word outside the four, because a typo would make both
predicates vacuous instead of red. [[#306]]'s own lesson was that a defect
described **by example** gets fixed by example; this is the predicate.

### Why nothing is `met`

**There are zero `met` rows.** 70 `partial`, 35 `gap`, 5 `not-applicable`
— counted by parsing the file, never by hand.

The 66/34/5 that stood here became 65/35/5 on 2026-10-20 ([[#496]]), when
**`SOC2-010`** (A1.3) moved back `partial` → `gap` under the owner's rule of
2026-10-13 (a control that needs someone to remember it is `not-started`,
applied to all of them): A1.3 tests recovery-plan procedures, there is no
recovery plan to test (`HIPAA-006`), and the drill, now run twice by hand,
tests a backup. That is `HIPAA-007`'s reason too. `controls.yaml` moved C-003,
C-016 and C-019 to `not-started` by the same rule; the rows they back keep
their grades, because this file grades a clause and that one a control
(`crosswalk.yaml` `meta.two_grading_rules`).

The 65/35/5 that stood before that became 66/34/5 on 2026-10-13 ([[#494]]), when
**`SOC2-010`** (A1.3) moved `gap` → `partial`. The only reason it gave for `gap`
was that no restore had been performed, and on 2026-10-13 a nightly database
dump was restored into a scratch database, once and by hand (`controls.yaml`
`C-018`). It did not reach `met`: no snapshot has ever been restored, the drill
is a hand step that had then run once, and its log is in this private repository.
**`HIPAA-007`** (164.308(a)(7)(ii)(D)) stays `gap`: it is the testing of
contingency plans, and there is no contingency plan to test (`HIPAA-006`).

The 64/36/5 that stood here became 65/35/5 on 2026-09-10, when C4-CONTROLS
moved **`SOC2-004`** (CC6.8) `gap` → `partial`. Same shape as the four below:
its stated reason for `gap` was *"No dependency scanning, image scanning or
endpoint control recorded"*, and dependency scanning **is** recorded — Trivy,
pip-audit and a CycloneDX SBOM on every push to main and every PR, derived from `ci.yml` by
[`scripts/collect_evidence.py`](scripts/collect_evidence.py) rather than
asserted. ⚠ **Nothing was re-graded on new evidence there either**: the scans
are report-only, so *"vulnerabilities are scanned"* is true and
*"vulnerabilities block a release"* is false, and that difference lives in the
row's `notes` where it can be read.

The 60/40/5 that stood here on 2026-09-02 became 64/36/5 the same day, when
C2-HARDEN resolved the six rows below. **Nothing was re-graded on new evidence.**
Three of the four that moved had given a *reason* for `gap` that C2 had already
retired — the published roster or §13 stated the wrong hosting country — and a row
may not keep a status whose stated justification no longer holds.

⚠ **The 2026-09-02 movement was 14 rows `gap` → `partial`, and not one reached
`met`.** C1 wrote [`incident-response.md`](incident-response.md), and its §12
records exactly which rows it moves and on what. **Four rows named in that
section deliberately did not move** and a later reader should not tidy them:
`ISO-011` (the plan documents the monitoring gap, it does not close it),
`QAT-001` (Art. 11(5) wants a personal-data management system, wider than an IR
plan), `KSA-004` (**the clause is still `TBD`, and a row whose citation nobody
has verified must not be upgraded however well attested its 72 hours is**), and
`GDPR-006` (already `partial`). The plan is in a private repository and has never
been exercised, so it is a control and not evidence: the first inspectable
evidence any of the fourteen will have is the dated artefact from §10's tabletop,
which nobody has run.

That is not modesty and it is not a placeholder. `met` requires named evidence a
third party could inspect, and the artefacts that would carry it — a BAA, a
record of processing, a restore test a third party could inspect, an auditor's
opinion — do not exist yet.
Several controls are genuinely strong: the hash chain plus the standalone
verifier is a real, unusual, independently checkable integrity control, and it
still is not `met`, because integrity is one clause of many and no one outside
Foxy has been asked to check it.

When C1 lands a signed BAA, `HIPAA-008` becomes `met`. A restore of a database
dump was run on 2026-10-13 and again on 2026-10-20 and the output kept, and
`SOC2-010` is still `gap`: a drill tests a backup, there is no recovery plan
for it to test, no snapshot has ever been restored, and the logs are in this
private repository, which no outsider can inspect. When somebody runs the
tabletop and keeps the output, the fourteen incident-response rows get their
first inspectable evidence. That is the shape of progress this file is built to
show. **Do not promote a row by reading the code** — and do not promote one by
reading a document either.

### `source`

Every row has one, and it names *where the clause text was verified*, not where
the control lives. Sources are graded in the text itself:

- **Primary** — the regulator's or standard-setter's own document. HIPAA
  (Cornell LII's reproduction of 45 CFR), EU AI Act (artificialintelligenceact.eu
  article pages), GDPR (gdpr-info.eu), PCI DSS v4.0.1 (the official standard PDF),
  SOC 2 (the AICPA-published red-lined TSC PDF), Qatar (the NCSA's own breach
  guideline, which quotes the Law verbatim).
- **Secondary, and it says so** — ISO/IEC 27001:2022 (the standard is paywalled;
  control *titles* verified, normative text not), Saudi PDPL and UAE PDPL (the
  official English texts were not machine-fetchable; the SDAIA PDF returns
  "Request Rejected"). Every such row carries a ⚠ in its `source`.
- **Not mapped, because its text is sold**: ISO/IEC 42001:2023. iso.org answered
  403 to an automated read on 2026-11-11, and the owner's answer the same day was
  "if both paid mark them and skip". It has no row; `meta.not_mapped` in
  `crosswalk.yaml` records it. NIST AI RMF 1.0's text is free, so it is mapped
  (NIST-002 to NIST-005, L58).

### `clause: TBD`

**Three** rows carry it: `NIST-001`, `KSA-004`, `QAT-004`. In each case the
*obligation* is attested but the *article number* is not, or sources disagree.

C0 had four. C0b resolved **`UAE-003`** to **Article (9)** — and found while doing
it that the row's *requirement* had also been wrong, because the secondary source
C0 was limited to gave a deadline ("immediately after having become aware") that
the official text does not contain: Art. 9(1) defers the period to the Executive
Regulations. A source good enough for the substance was not good enough for the
detail, which is the argument for primary texts in one line.

C0b did **not** resolve the other three, and `KSA-004`'s note records why the
thing that looked like corroboration was not: `saudiprivacylaw.com`'s article
index labels Art. 18 *"Data Breach Notifications"*, which would settle it — except
that the same index labels Art. 4 *"Prohibition of Certain Rights"* while the
statutory text on its own Art. 4 page **grants** rights. Its slugs are editorial
and were measured wrong at least once, so they do not count as a second source.

**TBD is a correct answer. An invented article number is a defect** — a crosswalk
with a hallucinated clause is worse than no crosswalk, because it will be read as
authoritative and quoted back at us by someone who checked.

One conflict was found and resolved rather than left TBD: Saudi cross-border
transfer is **Art. 29**, because SDAIA's own transfer regulation cites
"subparagraph (c) of paragraph (2) of Article (29) of the Law", which outranks a
secondary source that said Art. 28. `KSA-002` records both so the next reader does
not re-run the search.

---

## `surface_claims` — the bridge to C2

Separate from `rows`. It lists **every regime word on a customer-facing surface**,
with a verdict:

| verdict | Means |
|---|---|
| `backed` | A crosswalk row supports the claim as written. |
| `qualify` | True, but overclaims as written. C2 narrows it. |
| `delete` | Not true, or not supportable. C2 removes it. |

⚠ **The line numbers in `where` name a location in THIS repository**, at the SHA
in `meta.verified_against` — not on foxyaudit.tech, which still serves the
uncorrected pages until the 2026-09-18 floor. Where C2 applied a verdict and the
text is gone from this repo, `where` names the last SHA at which it was present
and says which commit removed it. The full reasoning is in
`crosswalk.yaml` `meta.line_number_semantics`; the short version is that
`git show <sha>:<path>` can check a number and nothing can check a number
attributed to a website. **Re-derive them by script, never by hand** — C2b's own
guard caught a hand-edited line number twice.

#### `pins` — because a line number is not an identifier ([[#307]])

⚠ **Re-deriving the numbers after C2 and C3b found two genuine drifts and could
not find the third thing that had happened.** `privacy.html:175` and
`trust.html:144` **did not move, and their text changed under them**, from
"United States" to "Qatar". A line-number refresh sees nothing in either
direction: the number is still correct and the claim is a different claim. The
blind spot sat exactly where this programme does its work — rewriting a sentence
in place on a page whose length does not change.

So every entry now also carries `pins`:

```yaml
pins:
  - at: "foxy-sale-page/trust.html:144"
    text: "Hosting Qatar (me-central1, Doha)"
retired_as: [hosting-country-united-states]
```

- **The fragment is the claim, not the sentence.** `trust.html:151`'s pin stops
  before "Q2 2027", because the date is a plan and may legitimately move while
  the claim does not.
- **Matched with tags stripped and whitespace squashed.** Wrapping a phrase in
  `<strong>`, re-indenting a cell or reflowing a paragraph does not fire it;
  changing what the sentence asserts does. A pin that breaks when somebody fixes
  a comma is a pin somebody deletes.
- **`pins: null` is allowed in exactly two cases and the guard checks which.**
  Either the claim is on no surface at all (`where: null`), or the text was
  deleted — and then `retired_as` must name the `retired` entry in `claims.yaml`
  whose `must_not_match` pattern fails if it comes back. **A `delete` verdict may
  not simply omit its pins.** Three of the four name text this repo no longer
  has; where a claim cannot be pinned by line it is pinned by pattern instead.
- **A `delete` entry may still carry pins**, and the hosting one does: its pins
  are the *replacement* text, which is what makes a rewrite back to a wrong
  country fail. A pin is not an endorsement of the claim above it.

21 pins over 9 entries, all verified against `4466996`/`81510ac` (identical
surfaces) by `test_every_pinned_claim_text_is_still_at_its_line`.

**A verdict is about the claim, not about the line.** A `delete` whose text this
repo no longer contains is still `delete`, because the live site still serves it.
Four `delete` verdicts stand today. Three of them are one defect:
**the published hosting region is wrong.** `privacy.html` §8 and §13, and the
`trust.html` subprocessor table, all state that hosting is in the **United
States**. Production runs in **GCP `me-central1-a` — Doha, Qatar**. §13 then names
the EU Standard Contractual Clauses for a US destination that is not where the
data is, so the transfer actually being made — EEA → Qatar, a country with no
adequacy decision — is disclosed nowhere. That is `GDPR-007`, and it is the most
serious row in the file.

The fourth is the SOC 2 status contradiction: `faq.html` and `pricing.html` say
*"We're currently completing our SOC 2 Type I audit"* while `trust.html` says
*"SOC 2 Type I — intended, but no auditor is engaged yet."* Both cannot be true.

Regenerate the inventory with:

```bash
grep -ril "HIPAA\|SOC 2\|GDPR\|PCI\|ISO 27001\|FedRAMP\|CCPA\|NIST" \
     foxy-sale-page/ foxy-dashboard/
```

⚠ **Then re-run per word with word boundaries.** The base64 image payloads in
these HTML files contain the letter sequences `pci`, `PDPL`, `NIST` and `LGPD`,
and a naive grep reports them as claims on pages that make none:

```bash
grep -rnE "\bPCI\b" --include=*.html foxy-sale-page/ | awk 'length($0)<400'
```

---

## The `soc2` vocabulary error, and what C2 did with it

C2 did **not** rename the `soc2` policy tag. Three code samples on the sale page
(`how-it-works.html:38`, `sdk.html:38`, `install.html:58`) are recorded in
`claims.yaml` as `qualified` instead, with the reasoning written down: the tag is
real and does what the docs say, so the samples are not false, but the NAME
implies a per-call check that cannot exist. Renaming it is an SDK change with a
live wire contract behind it, and the plan puts `sdk/` out of scope for C2.

The point of writing it down rather than fixing it is that the next phase
inherits a decision instead of rediscovering a problem.

## The three things no row may imply

1. **The AI judge cannot assess maliciousness.** It sees only bounded metadata —
   labels, names and counts, and since [[#393]] not even a hash —
   there is no content for it to read. `SOC2-005` and `EUAI-005` both carry the
   warning inline. Anything C3 builds on those rows must say so on the page.
2. **Foxy is the tool, not a certified entity.** The vault's line, and the right
   one: *never say "we are X compliant" — say "we help you prove your X
   compliance."*
3. **Content-blindness does not cover the platform-key leg.** `platform_keys_allowed()`
   lets privileged orgs grade on Foxy's own provider keys, sending customer event
   metadata to OpenAI and Google under Foxy's account. Raw prompts and responses
   still never leave the customer process — but that is a subcontractor
   relationship with no contract behind it (`HIPAA-015`).

---

## How to add a regime

1. **Add a `regimes:` entry.** Give it an `id` (SCREAMING_SNAKE), the official
   name with its instrument number, a `posture`, and `named_on` — the surfaces
   that mention it, or `[]`.

   `posture` is about what we **say**, not what we have:
   - `CLAIMED` — a customer-facing surface names this regime today.
   - `MAPPED-ONLY` — mapped here for planning; no surface names it.

   Every regime in this file is one Foxy is certified in exactly none of. Posture
   does not change that.

2. **Find the clauses, from a source you can name.** Prefer the regulator's own
   document. If you cannot reach it, use two independent secondary sources, put
   a ⚠ in `source` saying the primary was unreachable, and say why.

3. **Write rows.** Only clauses that plausibly touch what Foxy does — audit
   trails, logging and retention, security of processing, breach notification,
   subprocessors and transfers, records of processing, backup and recovery,
   change management. A crosswalk that maps every clause of every regime is a
   crosswalk nobody reads.

4. **Do not write `met`.** See above. When in doubt it is `partial`.

5. **Prefer a `gap` to a half-truth.** Per the plan's §3 warning: a clause we
   cannot map to a real control or a real piece of evidence is recorded as a
   gap. The crosswalk's value *is* that it is honest about what is missing.

6. **Check the surfaces.** If the new regime appears on a customer-facing page,
   add a `surface_claims` entry with a verdict — otherwise C2's guard has nothing
   to check it against. **Give it `pins` as well**, or `pins: null` with the
   reason the schema accepts; the guard fails an entry that declares neither.
   And ask whether the claim belongs to a **class** nobody has registered — a
   green guard says nothing about a class that does not exist ([[#295]]).

7. **Validate:**

   ```bash
   python -c "import yaml; yaml.safe_load(open('docs/compliance/crosswalk.yaml'))"
   ```

   and confirm every row still has a `source`, and that no row contradicts its
   own evidence field:

   ```bash
   python -c "
   import yaml, collections
   rows = yaml.safe_load(open('docs/compliance/crosswalk.yaml'))['rows']
   print(len(rows), 'rows', dict(collections.Counter(r['status'] for r in rows)))
   print('missing source:', [r['id'] for r in rows if not r.get('source')])
   print('gap with evidence:', [r['id'] for r in rows
                                if r['status'] == 'gap' and r['evidence'] is not None])"
   ```

   All three are asserted by `pytest tests/sale_page -q` as well; the one-liner is
   for while you are editing. **Every count in this file is derived that way and
   none is counted by hand.**

8. **Re-stamp `meta.verified_against`** with the SHA you read the repo at. A row
   without a SHA behind it is not a finding, it is a memory.

---

## What C0b added, and what it deliberately did not

**Added (2026-09-01, 25 rows, 4 regimes).** LGPD (Brazil) 6 rows · PIPEDA
(Canada) 4 · Singapore PDPA 5 · Australia Privacy Act 5 · plus `KSA-005`
(Art. 4, data subject rights) and `UAE-004` to `UAE-007`: the PDPL rows
`privacy.html` §14 omits, though nothing keeps a Gulf workspace out (there are
no paying customers, and evaluators' locations are not recorded: the owner,
2026-10-14).

The owner was offered *"give them rows or stop naming them"* and chose rows.

Three corrections came with it, all against primary texts C0 could not reach:

| | |
|---|---|
| `UAE-003` | `clause: TBD` → **Art. 9**, and its requirement text corrected. |
| `UAE-001`, `UAE-002` | secondary → **primary**, from the official UAE text. |
| `UAE-002` | **narrowed.** It cited Art. 22 — transfer where protection *is* adequate — for a transfer where it is not. Art. 23 is the article Foxy is actually under, and it is now `UAE-007`. |

⚠ **`UAE-002` is the one worth remembering.** The row was not wrong about the
regime, the obligation or the gap. It cited the article next door, and the two
articles have different routes out. A crosswalk is read by people who will look
the article up.

**Still deliberately not here:**

- **CCPA/CPRA** appears in `surface_claims` as `backed` — the claim made is about
  cookies and selling, and it is implemented — but it has no `rows`. Six entries
  in `claims.yaml` are backed by GDPR rows standing in, which is honest and is
  not the same as having rows. Same shape of hole as the one C0b just closed,
  one regime over.
- **A Gulf bullet in `privacy.html` §14.** `KSA-005` and `UAE-006` are `gap`
  partly because of it. Adding one is new legal copy about jurisdictions whose
  primary texts are not fully reachable, and it belongs with C1's DPA work where
  a lawyer sees it. Recorded in `claims.yaml` under `open_questions`.
- **The Compliance Passport's clause grouping.** That is C3. This file is the
  input to it: the Passport should group by crosswalk row id, not by `policy_tag`.
- **Any code change.** C0 wrote documents only. Nothing under `sdk/`, `backend/`
  or a frontend directory was touched.
