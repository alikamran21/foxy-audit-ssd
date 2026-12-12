# SOC 2 readiness — an internal assessment

**C4 of `foxy-extras/done/compliance-program-v2.md`.**
Written 2026-09-10 against `origin/main` at **`510351d`**. Companion to
[`controls.yaml`](controls.yaml), which is the register this document renders.

> ⚠ **This is an internal working paper and it is not a claim of any kind.**
> [`trust.html`](../../foxy-sale-page/trust.html) states *"We do not currently
> hold SOC 2"* and that **no auditor is engaged** yet, and
> `test_compliance_claims.py::test_the_soc2_status_is_the_one_trust_html_states`
> holds both sentences on the public page. Nothing below upgrades that, and
> `test_c4_controls.py::test_readiness_does_not_upgrade_the_public_soc2_position`
> fails the build on a sentence that tries to. This is engineering research
> written by a two-person team with no legal budget; no line of it has been
> reviewed by an auditor or a lawyer.

## What guards this document, and what does not

`tests/sale_page/test_c4_controls.py` holds four things here: the per-control
table in §4 is recounted against `controls.yaml` and fails on any disagreement;
the SOC 2 position above is pinned in both directions; the zero-`met` framing
fails if any crosswalk row ever reaches `met`; and this section has to keep
existing.

⚠ **Every other sentence of prose in this file is unguarded.** That is worth
saying plainly, because a reader who sees a test file named after this document
will otherwise assume the whole thing is held. It is not: the guard checks
consistency and shape, never truth. One phase earlier the Compliance Passport
shipped a section nothing guarded and it drifted inside a single commit, with 36
tests over the same files green — every one of them checking figures rather than
the sentences explaining them.

⚠ **And a hand-written `met` in this document's own §3 tables would not fail
anything.** Measured by mutation, not assumed: the zero-`met` guard reads
`crosswalk.yaml`'s rows plus the calibration SENTENCE below, and the table
recount matches only rows keyed by a control id, so a `met` typed into the
per-criterion table passes a green suite. That is the one sentence in this file
whose contradiction the guard cannot see — and it is the sentence the whole
assessment is calibrated on, which is why it is written here rather than left to
be discovered.

---

## 1 · The frame: an observation window that has not started

SOC 2 Type II is not an assessment of whether controls **exist**. It is an
assessment of whether they **operated over a period**, and the evidence has to
have accumulated during that period. `SOC2-013` (CC4.1) says it in one line:

> *"Type II needs an observation WINDOW of evidence that controls operated.
> Nothing is accumulating today, so the window starts the day someone starts
> it."*

That sentence was true when it was written and it is **still nearly true**, with
one correction this phase measured:

⚠ **One kind of evidence has been accumulating automatically all along, and
nobody had noticed.** `.github/workflows/ci.yml` generates a **CycloneDX SBOM and
uploads it as a run artifact on a push to main that changes more than docs and Markdown, on every pull request and in the monthly run**
(`dependency-scan`). The same workflow's other push jobs leave a dated run record
for the secret scan, pip-audit and the desktop modules in the same way. Every
other job leaves its record on a pull request (the integration tier when it
changes the backend), in the monthly run and on dispatch, never on a push: the
SDK and testbed suites, the backend hermetic tier, the verifier and the four
front-end guard suites since L69 (2026-11-19), and the backend integration tier
and the DAST scan since #357; MAIN's gate runs the full integration suite before
every merge, and that leaves no CI record. No human step
is involved in any of the CI runs. That is
a real observation window for the controls CI exercises, and it did not start
this week.

What has **not** started is everything else. Of 22 controls, **12 are backed by a
record that accumulates without anyone remembering** — every one of them a CI
record. The other 10 are evidenced by a script somebody has to run, by a
measurement taken once, or by nothing.

⚠ **That split is `evidencing`, not `status`, and an earlier draft of this
sentence used the wrong one.** It said 7 / 15, which is the count of controls
graded `implemented`. Four CI-backed controls — `C-002`, `C-009`, `C-013`,
`C-014` — are `partial`, and a fifth, `C-010`, was `not-started` on a claim this
round retired. Their records accumulate whether or not the control they record is
complete, which is the whole point of the frame above: a Type II window is about
evidence arriving, not about the control being finished.

⚠ **And the single highest-value thing this phase did not do is one step in
`ci.yml`.** `docs/compliance/scripts/collect_evidence.py` emits four dated
artefacts and nothing schedules it, which is why `C-022` is `not-started`
**despite having a working collector**. Adding one workflow step that runs it
would convert it, and would start a second window. That step was deliberately not
taken here: `.github/` is outside this phase's scope and CI minutes on this
private repository are billed, so it is an owner decision rather than a drive-by.

⚠ **`C-010` was in that sentence and no longer is** — see §5.7. Its record
was already accumulating; nobody had measured the mechanism that produces it.

## 2 · Zero `met`, and why that is the calibration

`crosswalk.yaml` holds **110 rows: 70 `partial`, 35 `gap`, 5 `not-applicable`,
and zero `met`**, counted by parsing, never by hand. `met` requires named
evidence a third party could inspect, and the artefacts that would carry it (a
BAA, a record of processing, a restore test a third party could inspect, an
auditor's opinion) do not exist. (The two restore drills, of database dumps on
2026-10-13 and 2026-10-20, are logged in this private repository.)

The same discipline governs this document, and the rule that enforces it is
**#291**: *"an untested snapshot is a belief, not a control."* Backups run (the
nightly dump from devops' crontab since 2026-10-12) and GCP takes daily disk
snapshots. One nightly dump was restored, into a scratch database, on
2026-10-13; **no snapshot has ever been restored**, so recovery from a lost VM
or disk is still a belief. `incident-response.md` defines severity levels,
duties over 18 crosswalk rows and roles for two people; **it has never been
exercised**, so it is a document. A control nobody has run is not a weak control
— it is an untested one, and an assessment that grades it as weak rather than
untested is telling the reader the wrong thing about what would fix it.

⚠ **The criterion column in §3 is the crosswalk row's own status, mapped**
(`partial` → partial, `gap` → not started). This document is deliberately **not
a second opinion about any clause**: where a criterion looks stronger than its
row, the disagreement belongs in the row, in the open, not in a fresh assessment
that quietly outranks it. Exactly one row was re-graded during this phase, and
it was re-graded in `crosswalk.yaml` with its reason — see §5.

## 3 · Per criterion

Fourteen SOC 2 criteria have a crosswalk row. `SOC1-001` is `not-applicable` —
no money moves on a customer's behalf and the wire payload carries no financial
field — and is not repeated here.

| Criterion | Row | Readiness | Controls | Evidence pointer |
|---|---|---|---|---|
| **CC6.1** logical access security | `SOC2-001` | partial | C-001, C-003, C-016 | CI run record for `backend-integration` (RLS, isolation, visibility tests). ⚠ The app's own DB role bypasses `FORCE` RLS, so staff are not isolated from tenants. |
| **CC6.6** external threats | `SOC2-002` | partial | C-002 | CI run record for the backend suites — **code paths only**. The deployed proxy and allowlist configuration cannot be read from here. |
| **CC6.7** transmission and removal | `SOC2-003` | partial | C-005, C-014, C-015 | The **public SDK on PyPI**, plus the CI record for `test_the_wire_gains_no_field_and_loses_none`. ⚠ #302: the KEK shares a host with the ciphertext it protects. |
| **CC6.8** unauthorized/malicious software | `SOC2-004` | partial | C-012, C-013 | The uploaded `sbom` artifact on every run, plus Trivy and pip-audit output in the job logs. ⚠ **Both scans are report-only** — see §5. |
| **CC7.2** anomaly monitoring | `SOC2-005` | partial | C-008 | CI run record for the backend hermetic suite. ⚠ The judge sees only bounded metadata (labels, names and counts; since #393 not even a hash) and **cannot assess maliciousness**; never cite this as detection of malicious traffic. |
| **CC7.3** evaluating security events | `SOC2-006` | partial | C-019 | `incident-response.md` §4's severity standard. **No artefact** — the plan has never been invoked or exercised. |
| **CC8.1** change management | `SOC2-007` | partial | C-009, C-010 | Commit history, plus a CI run per merge that changes more than docs and Markdown; a docs-only merge runs none. ⚠ Missing: any record that a change was **authorized and approved**, distinct from merged. |
| **CC9.2** vendor risk | `SOC2-008` | partial | C-021 | The published sub-processor roster on `privacy.html` §8 and `trust.html`, guarded so the pages cannot disagree. ⚠ **No vendor risk assessment exists for any provider.** |
| **A1.2** backup and recovery infrastructure | `SOC2-009` | not started | C-017 | None. `deploy/backup.sh` dumps nightly from devops' crontab since 2026-10-12, watched by the worker's alarm, but the dumps never leave the VM. GCP `default-schedule-1` writes daily snapshots — ⚠ but the schedule was never authorized, designed or approved as a control; it is a GCP default nobody chose, pinning no storage location, monitored by nothing. |
| **A1.3** recovery testing | `SOC2-010` | not started | C-018 | None for the clause. The restore drill's logs, `evidence/controls/backup-drill-2026-10-13.log` and `backup-drill-2026-10-20.log` (the first of a sealed dump): two nightly dumps restored into a scratch database, by hand, every count and the one chain head equal to production, one chain of 137 rows recomputed intact. ⚠ A drill tests a backup, and **no recovery plan exists for A1.3 to test** (`HIPAA-006`), so the row is `gap` since 2026-10-20 (#496, the owner's rule); **no snapshot has ever been restored**, nothing schedules the drill, and its logs are in this private repository. |
| **C1.1** identifying confidential information | `SOC2-011` | partial | C-005, C-011, C-014, C-015, C-016 | The public SDK; the gitleaks CI record. ⚠ Missing: a written data-classification scheme, which is what C1.1 asks for in an assessment. |
| **C1.2** disposal | `SOC2-012` | partial | C-021 | `privacy.html` §9's published erasure commitment; workspace deletion in the product. ⚠ Missing: a retention schedule saying **when** disposal happens by default. |
| **CC4.1** ongoing evaluation | `SOC2-013` | not started | C-022 | A collector exists (`crosswalk-posture`) and nothing schedules it. One snapshot on demand is not an ongoing evaluation. |
| **CC2.1** relevant, quality information | `SOC2-014` | partial | C-008, C-021 | `observability.py`, the staff audit trail, and CI records. |

### Criteria a control here covers that have **no crosswalk row**

⚠ Say the row is missing. **Never invent a criterion number** — a crosswalk with
a hallucinated clause is worse than no crosswalk, because it will be quoted back
by someone who checked. Each of these was confirmed absent by parsing all fifteen
SOC rows.

| Criterion | About | Readiness | Why it has no row |
|---|---|---|---|
| **CC6.2** | Registering and authorizing users before credentials are issued | not started | `C-004` is not started, and the criterion it would fail against does not exist. |
| **CC6.3** | Authorization, modification and **removal** of access | not started | `C-004` again. Removal is the half that bites a two-person team: there is no offboarding step anywhere, and no row asks for one. |
| **CC7.1** | Detecting configuration changes that introduce vulnerabilities | not started | `C-012` and `C-013` reach the dependency half on a push to main that changes more than docs and Markdown, on every pull request and in the monthly run; nothing watches deployed configuration. CC7.2 is about anomalies in operation, so citing it here would overreach. |
| **CC1.1** | Commitment to integrity and ethical values | not started | ⚠ **No control here bears on it** — one of the two entries whose `covered_by` is empty. `C-020` is the only control touching the CC1 *series* at all, and touching the series is not covering this criterion: it is security awareness training, it is not started, and implemented it would be a training record. The rest of it — governance, oversight, structure, competence, accountability — has no row either. ⚠ For a two-person company with no board, several CC1 criteria will be answered by **management assertion rather than by a control**, and an assessment that does not say so in advance will be surprised by it. |
| **CC3.1** | Specifying objectives to enable risk assessment | not started | ⚠ **No control here bears on it at all** — one of the two entries in this table whose `covered_by` is empty, `CC1.1` being the other. No formal risk assessment exists, not for the entity and per `SOC2-008` not for any vendor. The nearest thing that exists is `C-021`, which publishes the sub-processor roster `SOC2-008` (CC9.2) asks for: it identifies vendors and assesses none of them, which is a different criterion answered rather than this one partly answered. |

## 4 · Per control

This table is a **rendering of [`controls.yaml`](controls.yaml)**, not a second
source of truth for it. `test_c4_controls.py::test_the_readiness_table_matches_the_control_register`
recounts every line and fails on any disagreement — because two documents stating
the same status is two places for it to drift, and Phase 5 proved they drift
inside one commit.

| Control | What it is | Readiness | Evidence pointer |
|---|---|---|---|
| C-001 | Per-organisation row-level isolation | implemented | CI: `backend-integration` |
| C-002 | Perimeter and step-up authentication for staff surfaces | partial | CI (code paths); deployed config unreadable from here |
| C-003 | Shell access to production limited to one account | not started | #312, measured once on the VM 2026-09-02; nothing re-measures it (#496) |
| C-004 | Access provisioning, modification and removal | not started | none — and CC6.2/CC6.3 have no row |
| C-005 | Content-blindness: a closed wire contract | implemented | The public SDK; CI; `wire-contract` collector |
| C-006 | Tamper-evident hash chain, independently verifiable | implemented | CI: `pytest verifier`; **a customer's own export plus `foxy_verify.py`** |
| C-007 | Periodic review of the audit ledger | not started | none |
| C-008 | Metadata-anomaly grading by the judge pipeline | implemented | CI: backend hermetic suite |
| C-009 | Change management: branch, CI gate, merge | partial | Commit history, plus a CI run per merge that changes more than docs and Markdown (none for a docs-only merge) |
| C-010 | Linear migration history with a single head | implemented | CI: `backend-integration` runs `alembic upgrade head`, which a second head cannot resolve. ⚠ see §5.7 |
| C-011 | Secret scanning over the full commit history | implemented | CI: `secret-scan`, the one scan that can fail a build |
| C-012 | Dependency inventory: a CycloneDX SBOM | implemented | CI: the uploaded `sbom` artifact, on a push to main that changes more than docs and Markdown, on every pull request and in the monthly run |
| C-013 | Vulnerability scanning — Trivy and pip-audit | partial | CI job logs — **report-only, and nobody triages them** |
| C-014 | Provider keys encrypted at rest under a KEK | partial | CI: `test_crypto_secrets.py`. ⚠ #302 |
| C-015 | Move deployment secrets to a managed store | not started | **blocked** — the GCP-admin operations are unavailable |
| C-016 | Restrictive permissions on the production secrets file | not started | #311, measured on the VM 2026-09-02; nothing re-checks it (#496) |
| C-017 | Database and avatar backup | partial | none in this repository: the cron (installed 2026-10-12) and its alarm are on the VM; see §5 |
| C-018 | Restore testing | not started | the drill's logs, `evidence/controls/backup-drill-2026-10-13.log` and `backup-drill-2026-10-20.log`: a dump restored on each date, the second sealed; nothing schedules the drill; no snapshot ever restored |
| C-019 | Incident response plan | not started | none; defined, never exercised (#496) |
| C-020 | Security awareness training | not started | none |
| C-021 | Published claims checked against an asserted register | implemented | CI: the sale-page suite (678 tests at `510351d`); **the pages themselves are public** |
| C-022 | Ongoing evaluation of the control set | not started | `crosswalk-posture` collector — nothing schedules it |

## 5 · What this phase measured that the register did not already know

**1 · CI already emits one evidence artefact, and no compliance document said
so.** A CycloneDX SBOM is generated and uploaded on a push to main that changes
more than docs and Markdown, on every pull request and in the monthly run (`ci.yml`,
`dependency-scan`). "Dependencies are inventoried"
self-evidences today, and has for as long as that job has existed.

> ⚠ **"On every push" is shorthand and this document has now stopped using it.**
> `ci.yml` is scoped to `push` on `main`, `pull_request` and a monthly `schedule`;
> feature branches run nothing. Since #357 (2026-09-22) a push that changes only
> `docs/**` or Markdown runs no job, and since L69 (2026-11-19) a push runs only
> `secret-scan`, `dependency-scan`, `pip-audit` and `desktop-compile`: every other
> job runs on a pull request (the integration tier when it changes the backend),
> in the monthly run and on dispatch, and the monthly run covers both. The distinction matters for a
> Type II window: evidence accrues per merge that changes more than docs and Markdown, per PR and
> per month, not per commit
> anyone makes.

**2 · Two of the three security scans cannot fail a build.** `trivy-action`'s
`exit-code` input **defaults to `'0'`**, so its findings never fail the step —
and ⚠ **not because of the `exit-code: 0` line in `ci.yml`**, which could be
deleted without changing the build. The pip-audit step sets
`continue-on-error: true`; gitleaks runs with `--exit-code 1` and does fail it.
So:

> ⚠ **"Vulnerabilities are scanned" is true. "Vulnerabilities block a release" is
> false.** A CRITICAL finding can sit in a green build indefinitely, because
> nobody triages the output on a schedule either.

`collect_evidence.py ci-gates` derives **the Trivy and pip-audit halves** of
that classification from the workflow rather than restating them, so those
cannot go stale silently the way the sentence they replace did.

⚠ **The gitleaks half is NOT derived, and this paragraph used to imply the whole
classification was.** gitleaks is a `run:` step; the collector does not parse
shell and reports `findings_block_the_build: null` for it, with the reason now in
`findings_verdict_rests_on`. So **deleting `--exit-code 1` from `ci.yml` produces
a byte-identical artefact** while the sentence above goes stale — which is the one
thing "cannot go stale silently" denies. The third scan's blocking status is
asserted here and checked by a person, like every other sentence in this
document.

**3 · `SOC2-004` had kept a status whose stated justification no longer held.**
The row read *"No dependency scanning, image scanning or endpoint control
recorded. C4 scope"* and graded `gap`. Dependency scanning **is** recorded. Under
`docs/compliance/README.md`'s own rule — a row may not keep a status whose stated
reason has been retired — the row moved `gap` → `partial`, with the report-only
shortfall, the absent image scanning and the absent endpoint control written into
its notes. **Tally 64/36/5 → 65/35/5. Nothing reached `met`.** This is the one
row this phase re-graded, and it was found by the new guard's rule 3 rather than
by reading.

**4 · "The backup script exists" is not "the backup runs."** `deploy/backup.sh`'s
header documents the crontab line an operator is meant to install; nothing in
this repository, and nothing reachable from it, confirmed it was installed on
the production VM. ⚠ **2026-10-13 (#494):** on 2026-10-09 devops' crontab held
no Foxy backup line (only the roadmap site's own, which stays); on 2026-10-12
`backup.sh` went into it, to run at 03:15 UTC,
after the worker's alarm had read a dump written by hand as `ok`, and the
cron's first nightly dump was restored on 2026-10-13 (C-018). Nothing in this
repository can confirm it still runs; the alarm on the VM reads the newest dump
every hour. The GCP snapshots *are* measured (#291: 14 dailies over 18–31 Aug
2026, `KEEP_AUTO_SNAPSHOTS`) — and they sit in the **`eu` multi-region**, an
outbound transfer from Qatar nobody has assessed, and `guestFlush` is false, so
they are crash-consistent rather than application-consistent.

**5 · Three controls are blocked rather than pending**, and the distinction
matters for planning: C-003, C-015 and C-017 each have a part that needs admin
rights on the GCP project hosting the production VM, and nobody here holds GCP
project admin (#310). For C-003 it is the keys GCE can grant outside
`authorized_keys`; part of that may be readable from the VM's metadata server,
but no reading is recorded, so it stays blocked (and `not-started` by the owner's
rule, #496). A shell on the VM is not what blocks them: the owner has
one, as `devops` (the cut-over and the 2026-10-12 and 2026-10-13 backup blocks
ran there). **Until 2026-10-13 this item said the team had no shell either, and
named C-016;** re-checking C-016 needs only that shell, so it is no longer
blocked, only unrepeated. **Blocked is blocked, not partial.** No collector was
written for any of them, because a script that cannot run is the shape of
evidence rather than evidence.

**6 · Two register items settled since the last assessment.** #322 is closed at
`1e1f033` — CI's ignore list is now almost empty, so a docs-only commit runs the
suites and everything in this folder is covered by CI at all. ⚠ Undone on
2026-09-22 by #357 (`b828e4e`): the push trigger ignores `docs/**` and `**/*.md`
again, so a push that changes only this folder runs no job, and the monthly run is
what covers it. #317 and the
reachable half of #326 merged at `fea2942`: the Passport's arithmetic now matches
its fine print, and `JUDGE_FAIL_CLOSED` reaches both app services in all three
compose files with both `.env.example` files documenting it. ⚠ **Reachable is not
effective**: with the switch on, the worker still replaces an unreachable judge's
verdict with the rules engine's grade, so no stored row moves. What fail-closed
*should* do is an open owner decision and is not assessed here.

**7 — `C-010` was graded on a grep, and CI has been enforcing it all along.**
The row said *"nothing in CI checks this"* on the strength of a grep through
`backend/tests` for `heads()`, which the check does not call. What runs:
`backend/tests/integration/conftest.py`'s session-scoped autouse `_migrate`
fixture shells out to `python -m alembic upgrade head` with `check=True`, and
`ci.yml`'s `backend-integration` job runs that suite **on a pull request that
changes the backend, in the monthly run and on dispatch** (since #357, never on a
push; MAIN's gate runs it before every merge). Measured against alembic 1.18.5 on a copy of
`backend/migrations` rather than reasoned about: a second head makes the
resolution `alembic.command.upgrade` performs raise `CommandError: Multiple head
revisions are present`, and a `down_revision` naming an absent revision raises
`KeyError`. Either exits non-zero, `check=True` raises, and:

> ⚠ **A branched history errors the integration session before its first test.**
> It is not a deploy-time failure, which is what this document and the register
> both said it was. `C-010` moves `not-started` → `implemented`, and the
> `implemented` count moves 7 → 8.

What CI does **not** produce is the collector's reading — the base set, the chain
length, files that did not parse, two files sharing one revision id (alembic only
*warns* about that one). Those still land only when a person types the command,
which is why the collector is kept rather than retired.

⚠ **The error pattern matters more than the row.** A grep for an identifier the
mechanism does not use is what `Foxy — Where Claude Was Wrong` names, and it is
the same shape that sent an executor to the wrong line of `passport.py` one phase
earlier. Read the mechanism.

## 6 · If someone asked for the cheapest real movement

Ordered by evidence produced per hour spent, and every one of them produces a
**dated artefact**, which is the only currency a Type II window accepts.

1. **Run one restore and keep the output.** `A1.3` / `SOC2-010` / `C-018`.
   Converts a belief into a control and produces the first artefact in this whole
   programme that describes an event rather than an intention. **Done for a
   database dump on 2026-10-13 (#494):** the log is
   `evidence/controls/backup-drill-2026-10-13.log`, and `SOC2-010` moved to
   partial; again on 2026-10-20 for the first sealed dump
   (`backup-drill-2026-10-20.log`). On 2026-10-20 `SOC2-010` moved back to
   `gap` (#496): a drill tests a backup, and there is no recovery plan for A1.3
   to test. `C-018` stays not started: the drill is a hand step that nothing
   schedules. A snapshot restore has never been done, and the VM cannot see the
   snapshots (#310).
2. **Add one step to `ci.yml` running `collect_evidence.py`.** Converts `C-022`
   and starts a second observation window — and would put `C-010`'s richer
   reading, the part CI does not prove, into a dated artefact too. One line of
   YAML, an owner decision because it spends CI minutes.
3. **Run `incident-response.md` §10's tabletop and keep the output.** `CC7.3`,
   and the first inspectable evidence for the fourteen incident-response rows
   across twelve regimes — the highest-leverage single artefact in the programme
   per AQ-023.
4. **Write down who the security official is.** `HIPAA-002`, one sentence, a
   REQUIRED HIPAA specification, and a prerequisite for CC1.x ever being
   answerable by anything but assertion.
5. **Set a schedule for reviewing the audit ledger and record that it happened.**
   `HIPAA-001`, also REQUIRED, and the row already says the product feature is not
   the control.

None of these needs the production VM, a legal budget, or anyone's permission.
