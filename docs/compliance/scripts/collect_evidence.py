#!/usr/bin/env python3
"""Emit dated control-evidence artefacts by READING this repository.

C4 of ``foxy-extras/done/compliance-program-v2.md``. The operating fact this file
exists to satisfy is one sentence: **controls should self-evidence — a script,
not a calendar reminder.**

    python docs/compliance/scripts/collect_evidence.py --list
    python docs/compliance/scripts/collect_evidence.py               # all, write
    python docs/compliance/scripts/collect_evidence.py ci-gates      # one
    python docs/compliance/scripts/collect_evidence.py --check       # run, no write

Artefacts land in ``docs/compliance/evidence/controls/`` as
``<collector>-<YYYY-MM-DD>.json``. That folder is NOT
``docs/compliance/evidence/``: the parent is the sub-processor folder and its
README says so in its first line. Control evidence is a different object and
gets its own directory rather than making that README's own description false.

WHAT THIS SCRIPT MAY AND MAY NOT DO
-----------------------------------
⚠ **It reads. It does not act.** No collector opens a socket, touches the
production VM, connects to a database, or runs anything but ``git rev-parse``.
Everything here is a parse of a file already in the working tree.

⚠ **No secret, no key material, no customer data may reach an artefact**
(CLAUDE.md §6). Two collectors read files that sit next to secrets —
``.github/workflows/ci.yml`` names ``secrets.*`` expressions, and
``backend/app/schemas.py`` names hashed columns — so the writer runs
``_refuse_if_secret_shaped`` over the serialised artefact before it touches the
disk and raises rather than writing. A guard cannot catch a secret this script
never had; it can catch one a future collector picks up by accident, and that is
the failure mode worth a check.

⚠ **A control that would need the KEK or a tenant key to evidence itself gets no
collector here**, and its row in ``controls.yaml`` is ``not-started`` saying so.
Reading ``PROVIDER_KEY_ENCRYPTION_KEY`` to prove it is well-formed would put the
crown jewel in a JSON file in git, which is a worse outcome than the ungraded
control.

⚠ **Nothing that touches the production VM is here either.** ``#310``: the
infrastructure operations that would let a script check the deployed host are
not available to this team, so a collector for them would be a script that
cannot run — the shape of evidence rather than evidence.

WHAT AN ARTEFACT FROM THIS SCRIPT IS, AND IS NOT
------------------------------------------------
It is a **dated, reproducible snapshot of a fact this repository states about
itself**, taken by parsing rather than by reading. Anyone with the repo at the
recorded commit can re-run the collector and get the same answer, which is what
separates it from a claim in a document.

It is **not** third-party evidence. ``docs/compliance/README.md``'s definition
governs: evidence is what an OUTSIDE PARTY could obtain and inspect, and nobody
outside Foxy can clone this repo. Where a collector's subject is public — the
SDK is on PyPI, a CI run record is shown to whoever is given the repository —
the row says so; where it is not, the row's ``evidence`` stays ``null`` and the
artefact is an internal working paper. **Do not cite an artefact from this
script as evidence a customer's auditor could inspect.**

⚠ **And running this is still someone remembering to run it.** Nothing
schedules it. Four collectors emit a snapshot on demand; the only evidence in
this programme that accumulates without a human is what CI already emits on
pushes to main, pull requests and its monthly run. ``controls.yaml`` grades on that
difference and this docstring
exists so the difference cannot be read out of the file.
"""

from __future__ import annotations

import argparse
import ast
import datetime as _dt
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
OUT_DIR = ROOT / "docs" / "compliance" / "evidence" / "controls"

#: PyYAML is not stdlib and this script is not dependency-free — unlike
#: ``verifier/foxy_verify.py``, which is, because a customer's auditor runs it
#: without trusting us. Nobody outside Foxy runs THIS script, so the trade is
#: different: ``tests/sale_page/test_compliance_claims.py`` already imports yaml
#: at module scope to read ``claims.yaml``, so PyYAML is a hard dependency of
#: the compliance suite already and adding a hand-rolled indent parser for
#: ``ci.yml`` would be a second, worse YAML implementation to keep correct.
try:
    import yaml
except ModuleNotFoundError:                                   # pragma: no cover
    print("collect_evidence.py needs PyYAML: pip install pyyaml", file=sys.stderr)
    raise


# ── the secret refusal ────────────────────────────────────────────────────────

#: Shapes that must never reach an artefact. Deliberately crude and deliberately
#: over-broad: a false positive costs one collector run and a message naming the
#: pattern, a false negative writes a key into git history where `git rm` does
#: not remove it.
#:
#: ⚠ THIS IS A BACKSTOP, NOT THE CONTROL, AND IT HAS A MEASURED HOLE. The
#: name/value pattern needs a value of at least twelve characters, so a SHORT
#: secret passes it. That is tolerable only because of where the real defence
#: sits: no collector extracts a literal VALUE from anything. `ci-gates` reads
#: step names, `uses` and gate flags and never touches a `run:` body or an `env:`
#: block; `wire-contract` reads AST identifiers and never a constant's value;
#: the other two emit ids and integers. The emission surface carries names and
#: numbers, and this list catches a future collector that widens it by accident.
#: **Do not point a collector at a file of values and rely on these patterns.**
#:
#: ⚠ THERE IS NO SPECIAL CASE FOR ``${{ secrets.X }}``, AND THERE WAS ONE UNTIL
#: IT WAS MEASURED. The first cut stripped Actions expressions before the scan,
#: on the reasoning that a workflow file is full of the word ``secrets``. Two
#: measurements retired it: ``.github/workflows/ci.yml`` contains **no**
#: ``${{ secrets.* }}`` expression at all, and with the stripper removed all four
#: collectors still pass — because a name/value pattern needs a VALUE after the
#: separator and ``$`` is not one. It defended against nothing while reading as
#: a hazard that had been handled, which is the more expensive kind of dead code
#: in a file about honest evidence.
_SECRET_SHAPED = [
    # ⚠ THE NAME IS MATCHED BY ITS TAIL, NOT BY AN ALLOWLIST OF NAMES, and the
    # first cut got that wrong in the one place it could least afford to. It
    # listed `kek` and `private_key` and missed **PROVIDER_KEY_ENCRYPTION_KEY** —
    # the crown jewel's actual variable name — because the word `kek` does not
    # appear in it. A guard over secrets that does not know the name of the
    # secret it exists for is worse than none, since it is read as coverage.
    # Found by `test_the_collector_refuses_to_write_an_artefact_carrying_a_secret`,
    # which is why that test parametrises real shapes rather than asserting the
    # function exists.
    (re.compile(r"(?i)\b[A-Za-z0-9_.-]{0,40}"
                r"(?:key|secret|password|passwd|token|pepper|credential|seed)\b"
                r"\s*[:=]\s*['\"]?[A-Za-z0-9+/_\-]{12,}"),
     "a name/value pair whose name ends in a secret-shaped word and whose value "
     "is long enough to be one"),
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "a PEM private key block"),
    (re.compile(r"\b0x[0-9a-fA-F]{64}\b"), "a 32-byte hex value (an EVM private key is one)"),
    (re.compile(r"\bsk-[A-Za-z0-9]{20,}\b"), "an OpenAI-style key"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"), "a Google API key"),
]

def _refuse_if_secret_shaped(blob: str, where: str) -> None:
    """Raise rather than write. Called on the serialised artefact, not on the
    dict — a value nested six levels deep is a string in the JSON either way,
    and the JSON is what lands on disk."""
    for pattern, what in _SECRET_SHAPED:
        hit = pattern.search(blob)
        if hit:
            raise SystemExit(
                f"REFUSED to write {where}: the artefact contains {what}.\n"
                f"  matched at offset {hit.start()}\n"
                f"No control-evidence artefact may carry a secret, key material "
                f"or customer data (CLAUDE.md §6). Fix the collector; do not "
                f"weaken this check.")


# ── collector 1 · what CI actually gates on ───────────────────────────────────

#: ``on`` is a YAML 1.1 boolean, so ``yaml.safe_load`` returns the key ``True``
#: for the trigger block. Measured, not assumed — a lookup on the string ``"on"``
#: silently returns nothing and the collector would report "no triggers".
_ON_KEYS = (True, "on")


#: The keys that decide WHETHER an event fires, closed on purpose. An earlier
#: version read `branches` and `paths-ignore` only, so adding a `paths:` or a
#: `branches-ignore:` to ci.yml — either of which changes what CI gates on —
#: left the artefact byte-identical. Enumerated rather than "every key of the
#: event" so that no `env:`, `with:` or `run:` body can reach the artefact
#: through this collector.
_EVENT_FILTERS = ("branches", "branches-ignore", "paths", "paths-ignore",
                  "tags", "tags-ignore", "types")


def _continue_on_error(value: object) -> bool | None:
    """Does this ``continue-on-error`` mean true, false, or "cannot tell"?

    ⚠ ``value is True`` WAS THE WHOLE TEST, AND IT IS NOT GITHUB'S RULE. YAML
    gives ``True`` for a bare ``true`` and the string ``'true'`` for a quoted
    one; GitHub reads both as true. The identity check reported the quoted form
    as ``blocks_the_build: true`` — the exact opposite of the truth, on the
    headline key of the collector that stands behind C-010.

    ``None`` for a ``${{ }}`` expression: it is evaluated per-run against context
    this collector does not have, and guessing either way would be a verdict. The
    caller folds that into ``blocks_the_build: false`` and counts it separately in
    ``steps_whose_gate_status_is_not_derivable``, so "read as not-a-gate" and
    "could not be read" are distinguishable at the totals level and not only in
    the reading.

    ⚠ BOTH SCOPES GO THROUGH HERE NOW. ``job_continue_on_error`` kept the bare
    ``is True`` for a round after the step-level test stopped being it, so a
    quoted ``"true"`` on a JOB would have emitted ``job_continue_on_error:
    false`` beside a ``cannot_fail_the_job_because`` naming that very setting —
    the artefact contradicting itself in two adjacent keys. Measured against
    023a108 before the fix, with a quoted value added to ``dependency-scan``.
    """
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    text = str(value).strip().lower()
    if text in {"true", "false"}:
        return text == "true"
    return None


def _triggers(block: object) -> dict:
    """The `on:` block, per event, as ``{event: {<every key in _EVENT_FILTERS>}}``.

    Seven keys per event, each dash in the workflow's spelling folded to an
    underscore: ``branches``, ``branches_ignore``, ``paths``, ``paths_ignore``,
    ``tags``, ``tags_ignore``, ``types``. ⚠ THIS SENTENCE USED TO SAY TWO KEYS AND
    SPELL ONE OF THEM ``paths_ignored``. Round 4 widened the dict below it to
    close a blind spot — a ``paths:`` filter changing what CI gates on left the
    artefact byte-identical — and left the line above it describing the old
    output, which is the third round running that a fix has gone stale beside
    itself. The key is also ``paths_ignore`` now, not ``paths_ignored``; nothing
    outside this function ever read the old name.

    GitHub accepts three shapes and this collector reports what it finds rather
    than assuming the mapping form: ``on: push``, ``on: [push, pull_request]``
    and the mapping ci.yml uses. An event with no filters — ``workflow_dispatch:``
    parses to ``None`` — gets nulls, not a missing entry, because "this event
    triggers the workflow and filters nothing" is an answer.
    """
    if isinstance(block, str):
        block = {block: None}
    elif isinstance(block, list):
        block = {event: None for event in block}
    elif not isinstance(block, dict):
        block = {}
    out = {}
    for event, spec in block.items():
        spec = spec if isinstance(spec, dict) else {}
        out[str(event)] = {k.replace("-", "_"): spec.get(k) for k in _EVENT_FILTERS}
    return out


#: L69 · the one job condition this collector reads: a job whose `if:` is it, alone or as an operand of a top-level
#: `&&` chain (L70, #733: `_off_push_if`), never runs on a push.
_OFF_PUSH = "github.event_name != 'push'"
#: L70 (#733) · GitHub's status functions. GitHub skips a job whose needed job was skipped unless its `if:` holds one;
#: with one, the condition decides, so a skipped need does not keep the job off a push.
_STATUS_FUNCTION = re.compile(r"\b(?:always|success|failure|cancelled)\s*\(\s*\)")


def _off_push_if(condition: object) -> bool:
    """L70 (#733) · whether a job's ``if:`` alone keeps it off a push: the
    expression, with a ``${{ }}`` around it removed, is exactly the off-push
    test, or is a top-level ``&&`` chain (outside quotes and parentheses) in
    which one operand is exactly that test. A top-level ``||``, a negation, or
    any other form is not read: it was a substring match, which read both
    ``off-push || other`` and ``!(off-push)`` as off push."""
    expr = str(condition or "").strip()
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2].strip()
    operands, depth, quoted, start, i = [], 0, False, 0, 0
    while i < len(expr):
        if expr[i] == "'":
            quoted = not quoted
        elif not quoted and expr[i] == "(":
            depth += 1
        elif not quoted and expr[i] == ")":
            depth -= 1
        elif not quoted and depth == 0 and expr[i:i + 2] == "||":
            return False
        elif not quoted and depth == 0 and expr[i:i + 2] == "&&":
            operands.append(expr[start:i].strip())
            start, i = i + 2, i + 1
        i += 1
    operands.append(expr[start:].strip())
    return _OFF_PUSH in operands


def _runs_on_push(triggers: object, jobs: dict) -> dict:
    """L69 rework 2 (U2) · whether a push runs each job: true, false, or null where it cannot tell.

    False for every job when ``on:`` has no ``push``. Otherwise false when the
    job's ``if:`` keeps it off a push alone (``_off_push_if``), or when a job in
    its ``needs:`` is false and its ``if:`` holds no status function (GitHub
    skips a job whose needed job was skipped unless its ``if:`` holds
    ``always()``, ``success()``, ``failure()`` or ``cancelled()``); true when it
    has no ``if:`` and every job it needs is true; null otherwise. Any other
    ``if:`` is evaluated per run against context this collector does not have,
    so it says null rather than guess: rework 1 read every such job, and every
    job of a workflow with no push, as true. L70 (#733): and this read an
    ``||`` or a negation holding the off-push test, and a status function over
    a skipped need, as false.
    """
    if "push" not in _triggers(triggers):
        return {name: False for name in jobs}
    read: dict = {}

    def one(name: str, path: tuple = ()):
        job = jobs.get(name)
        if name in read or not isinstance(job, dict) or name in path:
            return read.get(name)
        needs = job.get("needs") or []
        upstream = [one(n, path + (name,)) for n in ([needs] if isinstance(needs, str) else needs)]
        if _off_push_if(job.get("if")):
            read[name] = False
        elif any(v is False for v in upstream):
            read[name] = None if _STATUS_FUNCTION.search(str(job.get("if") or "")) else False
        elif "if" not in job and all(v is True for v in upstream):
            read[name] = True
        else:
            read[name] = None
        return read[name]

    return {name: one(name) for name in jobs}

#: ⚠ THE ACTION'S DEFAULT IS THE FACT, NOT THE LINE IN THE WORKFLOW.
#: ``aquasecurity/trivy-action`` declares ``exit-code`` with a default of ``'0'``,
#: so findings never fail the step UNLESS the workflow sets a non-zero value. An
#: earlier version of this collector derived "report-only" from the PRESENCE of
#: ``exit-code: 0`` in ci.yml, which gets the right answer for the wrong reason:
#: deleting that line changes nothing about the build and would have flipped this
#: collector's verdict to "blocking". Absence and ``0`` mean the same thing and
#: are treated the same below.
_TRIVY = "aquasecurity/trivy-action"

#: Actions whose findings-vs-exit semantics this collector is willing to state,
#: each with the default the verdict rests on. Anything not here gets ``None``
#: rather than a guess. Stated in the artefact so a reader can check the premise
#: instead of taking the verdict on trust.
_ACTION_SEMANTICS = {
    _TRIVY: ("aquasecurity/trivy-action: the `exit-code` input defaults to '0', "
             "so a scan reports findings and exits 0 unless the workflow sets a "
             "non-zero value."),
}

#: ⚠ A ``trivy-action`` STEP IS NOT NECESSARILY A VULNERABILITY SCAN. The same
#: action generates the CycloneDX SBOM, and ci.yml's ``dependency-scan`` job uses
#: it twice: once to scan and once to emit ``sbom.json``. Counting the second as a
#: scanner made ``scanners_whose_findings_do_not_block`` say 2 where one scanner
#: exists. These are Trivy's SBOM output formats; a step naming one is producing a
#: bill of materials, and "do findings block" is not a question it has.
_SBOM_FORMATS = frozenset({"cyclonedx", "spdx", "spdx-json", "github"})


def _findings_block(uses: str, with_block: dict) -> tuple[bool | None, str | None]:
    """Do FINDINGS from this step exit non-zero? With the premise that says so.

    Returns ``(verdict, why)``. The verdict is ONLY the scanner question: is the
    tool configured to exit non-zero when it finds something? It deliberately
    does NOT fold in ``continue-on-error`` — that is ``blocks_the_build``'s
    question, and answering both here is how a scan gets read as a gate. An
    earlier version returned ``findings and not reasons``, which made a scanner
    with ``exit-code: 1`` under ``continue-on-error: true`` report ``false``, the
    one value the artefact's own ``reading`` says means the opposite of that.

    ``why`` is the premise the verdict rests on, or — when the verdict is
    ``None`` — the reason there is none, so a null is never silent.

    ⚠ ``None`` FOR ``run:`` STEPS, DELIBERATELY. gitleaks fails the build on a
    finding and pip-audit does not, and both facts live in a shell script this
    collector does not parse — a regex over a shell line is the shape of
    conclusion that put "nothing in CI checks this" into C-010 for a phase.
    ``blocks_the_build`` already carries pip-audit's ``continue-on-error``, which
    is the half that IS derivable.

    ⚠ EVERY RETURN CARRIES A ``why``, INCLUDING THE UNINTERESTING ONES. The
    version that shipped in d1646a4 returned ``(None, None)`` for anything that
    was not a trivy-action step, which was 36 of the 38 steps in ci.yml — the
    gitleaks step this docstring singles out among them — while the artefact's
    ``reading`` promised a reason on every step. A reading that describes a field
    the artefact does not fill is the same defect as a control graded on a claim
    nobody checked; it is cheaper to fill the field.
    """
    if not uses:
        return None, ("this step declares no `uses:` — it is a `run:` step, and "
                      "this collector does not parse shell, so findings-vs-exit "
                      "is left unstated even where it is known.")
    if _TRIVY not in uses:
        return None, (f"this collector states findings-vs-exit semantics only "
                      f"for the actions in action_semantics_relied_on, and "
                      f"{uses} is not one of them, so no verdict is offered "
                      f"rather than one being guessed.")
    fmt = str(with_block.get("format") or "").strip().lower()
    if fmt in _SBOM_FORMATS:
        return None, (f"this trivy-action step sets format: {fmt}, so it "
                      f"GENERATES A BILL OF MATERIALS rather than scanning for "
                      f"vulnerabilities; findings-vs-exit is not a question it "
                      f"has, and it is not counted as a scanner.")
    raw = str(with_block.get("exit-code", "0")).strip() or "0"
    try:
        return int(raw) != 0, _ACTION_SEMANTICS[_TRIVY]
    except ValueError:
        return None, (f"this trivy-action step sets exit-code: {raw!r}, which is "
                      f"not an integer; the verdict is not derivable from it.")


def collect_ci_gates() -> dict:
    """Which CI steps can fail a build, and which only report.

    ⚠ **This is the collector the phase brief asked for by name**, and it emits
    TWO keys per step because there are two questions and conflating them is how
    a scan gets read as a gate. ``blocks_the_build`` is Actions semantics: can a
    non-zero exit from this step fail the job? ``findings_block_the_build`` is the
    scanner question: does the tool exit non-zero on a finding at all?

    The repo runs three security scans on every push to main and every pull
    request, and *none of the three can fail the build on a finding except
    gitleaks*. pip-audit's step carries ``continue-on-error: true``, so it cannot
    fail the job however it exits. Trivy's filesystem scan CAN fail the job and
    never will on a finding, because trivy-action's ``exit-code`` defaults to
    ``'0'`` — which is a fact about the action, not about the ``exit-code: 0``
    line in ci.yml, and deleting that line would change nothing. gitleaks'
    verdict is ``null`` here: it is a ``run:`` step and this collector does not
    parse shell.

    ⚠ THE THIRD SCAN IS pip-audit, NOT THE SBOM STEP. ``dependency-scan`` calls
    trivy-action twice — once to scan, once to emit ``sbom.json`` — and the
    second is a bill of materials, not a vulnerability scan. It gets a ``null``
    findings verdict for that reason, stated in ``findings_verdict_rests_on``,
    so ``scanners_whose_findings_do_not_block`` counts scanners rather than
    trivy-action steps.

    "Vulnerabilities are scanned" is true; "vulnerabilities block a release" is
    false; the difference is a control-strength fact and this collector derives
    it from the action's semantics rather than restating a workflow line.
    """
    path = ROOT / ".github" / "workflows" / "ci.yml"
    doc = yaml.safe_load(path.read_text(encoding="utf-8"))

    triggers = {}
    for key in _ON_KEYS:
        if key in doc:
            triggers = doc[key]
            break

    jobs = []
    pushed = _runs_on_push(triggers, doc.get("jobs") or {})
    for job_name, job in (doc.get("jobs") or {}).items():
        steps = []
        for step in job.get("steps") or []:
            uses = str(step.get("uses") or "")
            with_block = step.get("with") or {}
            reasons = []
            undecidable = False
            for scope, raw_coe in (("step", step.get("continue-on-error")),
                                   ("job", job.get("continue-on-error"))):
                coe = _continue_on_error(raw_coe)
                if coe is True:
                    reasons.append(f"{scope} sets continue-on-error: "
                                   f"{raw_coe!r}, which GitHub reads as true")
                elif coe is None:
                    # Not derivable. Reported as a reason rather than ignored:
                    # this collector will not claim a step gates the build when
                    # it cannot read the condition that decides whether it does.
                    # ⚠ AND COUNTED, because folding it into blocks_the_build
                    # false makes it indistinguishable from a read
                    # continue-on-error AT THE TOTALS LEVEL, which is where a
                    # reader looks first. The reading disclosed the fold; the
                    # numbers did not.
                    undecidable = True
                    reasons.append(
                        f"{scope} sets continue-on-error: {raw_coe!r}, an "
                        f"expression evaluated per-run against context this "
                        f"collector does not have. blocks_the_build is reported "
                        f"false because an unreadable condition is not a gate "
                        f"this artefact will assert.")
            findings, why_findings = _findings_block(uses, with_block)
            steps.append({
                "name": step.get("name") or uses or "<unnamed>",
                "uses": uses or None,
                # Actions semantics only: does a NON-ZERO EXIT from this step fail
                # the job? Says nothing about what the tool exits on.
                "blocks_the_build": not reasons,
                "cannot_fail_the_job_because": reasons or None,
                # The other question, and ONLY it: does the SCANNER exit
                # non-zero on a finding? None = not derivable, or not a scanner.
                "findings_block_the_build": findings,
                "findings_verdict_rests_on": why_findings,
                # Distinguishes "read as not-a-gate" from "could not be read".
                "gate_status_is_not_derivable": undecidable,
            })
        jobs.append({
            "job": job_name,
            # L69 rework 1 (T2) · the job's own condition, verbatim (null when it has none), and whether a push runs
            # it. `on:` alone says the workflow runs on a push to main; since L69 five of its jobs never do.
            # Rework 2 (U2): read through _runs_on_push, from the if:, the needs: and the on:.
            "if": job.get("if"),
            "runs_on_push": pushed[job_name],
            # ⚠ THROUGH THE HELPER, like the step-level test in the loop above.
            # (It said "29 lines above" and the distance was 42 by then. A
            # comment that counts lines is stale the next time anything moves;
            # naming the thing is what stays true.)
            # This stayed `is True` when that one stopped being it, so a quoted
            # "true" on a JOB would have emitted job_continue_on_error: false
            # beside a cannot_fail_the_job_because naming that very setting. No
            # job in ci.yml sets it today, which is why nothing false shipped.
            "job_continue_on_error": _continue_on_error(
                job.get("continue-on-error")) is True,
            "steps": steps,
            "blocking_steps": sum(1 for s in steps if s["blocks_the_build"]),
            "steps_that_cannot_fail_the_job": sum(
                1 for s in steps if not s["blocks_the_build"]),
            "scanners_whose_findings_do_not_block": sum(
                1 for s in steps if s["findings_block_the_build"] is False),
            "steps_whose_gate_status_is_not_derivable": sum(
                1 for s in steps if s["gate_status_is_not_derivable"]),
        })

    # ⚠ NAMED HERE SO THE READING CAN CITE IT RATHER THAN CLAIM IT. The reading
    # said "It is 0 today" -- correct, hand-typed, and nothing asserted it, which
    # is the shape this same commit removed from _payload_keys ("an 18-key
    # allowlist"). One ${{ }} continue-on-error would have made the sentence
    # contradict the totals three lines below it.
    not_derivable = sum(j["steps_whose_gate_status_is_not_derivable"] for j in jobs)

    artefacts = []
    for job in (doc.get("jobs") or {}).values():
        for step in job.get("steps") or []:
            if str(step.get("uses") or "").startswith("actions/upload-artifact"):
                with_block = step.get("with") or {}
                artefacts.append({"name": with_block.get("name"),
                                  "path": with_block.get("path")})

    return {
        "workflow": ".github/workflows/ci.yml",
        # ⚠ EVERY EVENT IN `on:`, NOT ONLY `push`. This read triggers["push"]
        # alone, so every artefact carried runs_on_push_to: ["main"] and no
        # pull_request key at all — while docs/compliance/README.md and SOC2-004
        # both cite the "and every pull request" half as DERIVED HERE rather than
        # asserted. A claim is only derived where it says it is if the collector
        # actually reads the thing. Iterating the whole block is also shorter
        # than two hard-coded lookups and cannot miss the next event added.
        "triggers": _triggers(triggers),
        "jobs": jobs,
        "totals": {
            "jobs": len(jobs),
            "steps": sum(len(j["steps"]) for j in jobs),
            "blocking_steps": sum(j["blocking_steps"] for j in jobs),
            "steps_that_cannot_fail_the_job": sum(
                j["steps_that_cannot_fail_the_job"] for j in jobs),
            "scanners_whose_findings_do_not_block": sum(
                j["scanners_whose_findings_do_not_block"] for j in jobs),
            "steps_whose_gate_status_is_not_derivable": not_derivable,
        },
        "uploaded_artifacts": artefacts,
        "action_semantics_relied_on": sorted(_ACTION_SEMANTICS.values()),
        "reading": (
            "TWO DIFFERENT QUESTIONS, AND THEY ARE NOT THE SAME. "
            "blocks_the_build=false means a non-zero exit from the step cannot "
            "turn the build red at all, and cannot_fail_the_job_because names "
            "the continue-on-error that does it. findings_block_the_build "
            "answers ONLY the other question -- is the SCANNER configured to "
            "exit non-zero when it finds something? -- and deliberately says "
            "nothing about whether the step could fail the job, because folding "
            "both into one boolean is how a scan gets read as a gate. READ THE "
            "PAIR: blocks_the_build=true with findings_block_the_build=false is "
            "the weaker and easier-to-miss shape, a step that CAN turn the build "
            "red and never will, and it is what the Trivy filesystem scan is. "
            "null means the verdict is not derivable, or the step is not a "
            "scanner at all -- this collector does not parse shell, so a `run:` "
            "step's findings behaviour is left unstated even where it is known, "
            "and a trivy-action step emitting an SBOM is not asked the question. "
            "findings_verdict_rests_on says which, and why, on every step: a "
            "non-null verdict names the action default it rests on (also listed "
            "in action_semantics_relied_on), and a null names the reason there "
            "is no verdict. Check the premise before quoting the verdict. "
            "scanners_whose_findings_do_not_block counts the steps whose "
            "findings_block_the_build is false, and therefore counts SCANNERS "
            "rather than trivy-action steps. "
            "steps_that_cannot_fail_the_job AND "
            "steps_whose_gate_status_is_not_derivable MUST BE READ TOGETHER: a "
            "step whose continue-on-error is a ${{ }} expression is folded into "
            "blocks_the_build false, so it is counted as not-a-gate, and the "
            "second number is how many of those are really "
            f"could-not-be-read -- {not_derivable} of them in this artefact, "
            f"read off the same steps rather than typed into this sentence. "
            "Without it the fold is visible "
            "only in prose, and a reader looks at the totals first. "
            "cannot_fail_the_job_because quotes the continue-on-error value it "
            "read, because GitHub accepts a bare true and a quoted 'true' alike "
            "and an expression it can only evaluate per-run; where the value is "
            "an expression this collector reports blocks_the_build false and "
            "says so there, rather than asserting a gate whose condition it "
            "cannot read. "
            "triggers names EVERY event in the `on:` block -- not only push -- "
            "with all seven of that event's filter keys (branches, "
            "branches-ignore, paths, paths-ignore, tags, tags-ignore, types), "
            "null where absent, and NOTHING else from the event: no env, no "
            "with, no run bodies. So the "
            "pull_request half of \"every push to main and every pull request\" "
            "is derived here rather than asserted, and adding a paths: filter "
            "that narrows what CI gates on changes this artefact. "
            "runs_on_push is read from each job's own if: and needs: (false when "
            "the if: is github.event_name != 'push' alone or as an operand of a "
            "top-level && chain, or when a job it needs is false and the if: "
            "calls none of always(), success(), failure() and cancelled(); true "
            "when the job has no if: and every job it needs is true; null "
            "otherwise, a condition the collector does not evaluate), and is "
            "false for every job when the workflow's on: has no push. "
            "uploaded_artifacts is the "
            "evidence CI already emits without anyone remembering to emit it."),
    }


# ── collector 2 · the closed wire contract ────────────────────────────────────

#: Field names that would carry, or could be read as carrying, the raw text the
#: SDK exists not to send. ``prompt_hash``/``response_hash`` are excluded by the
#: ``_hash`` suffix rather than by being listed, so a future ``prompt_digest``
#: still trips it.
_CONTENT_WORDS = ("prompt", "response", "text", "content", "body", "message",
                  "completion", "input", "output")
_NOT_CONTENT_SUFFIX = ("_hash", "_hashes", "_commit", "_commitment", "_count",
                       "_type", "_alg", "_id", "_seq", "_tag", "_signals")


def _looks_like_content(field: str) -> bool:
    if field.endswith(_NOT_CONTENT_SUFFIX):
        return False
    return any(word in field for word in _CONTENT_WORDS)


def _own_scope(node: ast.AST):
    """Every node in this function's own body, NOT descending into nested defs.

    ``ast.walk`` descends into everything, and a ``return`` inside a nested
    helper belongs to the helper, not to the function being read. Nested
    ``def``/``async def``/``class``/``lambda`` are therefore pruned whole.
    """
    stack = list(getattr(node, "body", []))
    while stack:
        current = stack.pop()
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef,
                                ast.ClassDef, ast.Lambda)):
            continue
        yield current
        stack.extend(ast.iter_child_nodes(current))


def _returned_dict_keys(tree: ast.AST, func: str) -> tuple[set[str], bool] | None:
    """Constant keys of the dict literals a named function returns, or ``None``.

    ``None`` means THE FUNCTION WAS NOT FOUND, and it is a distinct answer from
    "found, and it returns no keys". The caller turns it into a note.

    Second value is ``True`` when every ``return`` in it was a dict literal (or
    bare), so the key set can be called complete for that function. A ``return
    some_call()`` makes it ``False`` and the caller must say so rather than
    presenting a partial set as a whole one.

    ⚠ BOTH HALVES OF THIS EXISTED AS A BLIND SPOT AND BOTH WERE PROBED, NOT
    ARGUED. The version in 023a108 matched ``ast.FunctionDef`` only and returned
    ``(set(), True)`` when nothing matched — so the caller appended no note and
    the keys simply vanished, while ``_payload_keys``'s docstring promised that an
    unresolvable shape "is named in the third return value instead of being
    silently absent". Measured on ``ruleset.provenance``: making it ``async def``
    dropped ``ruleset_version`` and ``ruleset_hash`` from the artefact with
    ``event_metadata_shapes_not_resolved`` still null, and renaming it behind
    ``provenance = _provenance_impl`` did the same. That is the SDK-1.7.0 blind
    spot the cross-module walk was written to close, re-armed one refactor away.
    ``async def`` is now FOUND; a rename or alias is NOTED.

    ⚠ MODULE LEVEL ONLY, AND THAT IS A CORRECTION TO THE FIRST VERSION OF THIS
    FIX. The caller resolves ``meta.update(<module>.<func>())``, so the target is
    a MODULE ATTRIBUTE — and a method on a class is reachable as
    ``module.Class.func``, never as ``module.func``, while a function nested
    inside another is reachable from outside not at all. ``ast.walk`` descends
    into both, so matching on it read a same-named def that could not be the one
    called: the opposite failure to the one above, silently ADDING keys from the
    wrong function rather than dropping the right ones. Measured on six shapes —
    module-level def, ``async def``, a method, a nested def, absent, and a
    non-literal return. Only the first two resolve; the rest are ``None`` or
    incomplete, and the caller notes them.

    ⚠ AND THE SAME DESCENT WAS STILL IN THE HARVEST. Finding the function was
    fixed above; READING it was not, because the inner loop was still
    ``ast.walk(node)`` — so a ``return`` inside a helper nested in the target was
    collected as the target's own. Probed in three directions, all wrong and two
    of them not obvious: a nested ``return {"oops_not_a_wire_key": 1}`` added a
    PHANTOM KEY with ``complete=True`` and no note; with the target itself
    returning ``None`` the phantom was the ONLY key; and a nested NON-literal
    return set ``complete=False`` against a target whose own return was a clean
    literal — a false note in the other direction.

    The phantom is the sharp one. A key the SDK never sends lands outside the
    server's 18-key allowlist, so ``event_metadata_emitted_but_not_accepted``
    goes non-empty and rule 7 fails saying the whole batch is lost — over a key
    that does not exist. ``_own_scope`` prunes nested scopes instead.
    """
    keys: set[str] = set()
    complete = True
    found = False
    for node in tree.body if isinstance(tree, ast.Module) else []:
        if not (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name == func):
            continue
        found = True
        for inner in _own_scope(node):
            if not isinstance(inner, ast.Return) or inner.value is None:
                continue
            if isinstance(inner.value, ast.Dict):
                for key in inner.value.keys:
                    if isinstance(key, ast.Constant) and isinstance(key.value, str):
                        keys.add(key.value)
                    else:
                        complete = False
            elif not (isinstance(inner.value, ast.Constant)
                      and inner.value.value is None):
                complete = False
    return (keys, complete) if found else None


def _import_aliases(tree: ast.AST) -> dict[str, str]:
    """Local name -> module name, read out of the file's own import statements.

    ⚠ WITHOUT THIS, RESOLUTION WAS name-TO-FILENAME AND client.py ALREADY HAS A
    COUNTEREXAMPLE: ``from . import policy as policy_engine``. A
    ``meta.update(policy_engine.x())`` would have looked for ``policy_engine.py``,
    not found it, and emitted a note saying it "is not in sdk/src/foxy_audit/" —
    which is not true of ``policy``, only of the alias. A wrong reason for a null
    is worse than no reason, because it sends the reader to look for the wrong
    thing.
    """
    aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for name in node.names:
                aliases[name.asname or name.name] = name.name
        elif isinstance(node, ast.Import):
            for name in node.names:
                aliases[name.asname or name.name] = name.name.split(".")[-1]
    return aliases


def _payload_keys(tree: ast.AST, sdk_dir: pathlib.Path
                  ) -> tuple[list[str], list[str], list[str]]:
    """Every key the SDK writes into the outbound ``payload`` dict, and every
    key it writes into ``payload["event_metadata"]``. Third value: the shapes
    this walker could NOT resolve, stated in the artefact.

    Five syntactic shapes reach ``event_metadata`` in ``client.py``. Four are
    walked here directly: the dict literal, ``payload["k"] = v``,
    ``payload["event_metadata"] = {...}`` built as a local named ``meta``, and
    ``payload.setdefault("event_metadata", {})["k"] = v``. The fourth exists
    twice and the code's own comments call it "a third way in" and "a fourth way
    in", which is exactly why enumerating by hand was never going to hold.

    ⚠ THE FIFTH IS ``meta.update(<module>.<func>())`` AND THIS DOCSTRING USED TO
    CLAIM THERE WERE ONLY FOUR. ``client.py:1099`` is
    ``meta.update(ruleset.provenance())``, which has contributed
    ``ruleset_version`` and ``ruleset_hash`` since SDK 1.7.0 (9cbe743,
    2026-08-13) — and neither key appeared in this collector's output, on the
    collector that stands behind content-blindness. It is now resolved across
    modules: the called function is parsed out of ``sdk/src/foxy_audit/`` and its
    returned dict keys read. A shape that cannot be resolved that way is named in
    the third return value instead of being silently absent.

    ⚠ AND COMPLETENESS IS STILL NOT CLAIMED, because one shape cannot be walked
    at all: ``meta = _reserve_provenance(metadata)`` forwards the CALLER's
    metadata dict minus the reserved keys, and a caller's keys are arbitrary by
    construction — no AST can enumerate them. ``_metadata(kwargs, response)``
    likewise builds from an allowlist tuple and from ``response_metadata()``.
    What bounds those at the wire is the SERVER: ``LogIngest``'s
    ``_metadata_is_content_blind`` validates ``event_metadata`` against an
    allowlist and rejects the whole request, which is the enforcement this
    artefact points at rather than replaces. That allowlist is now DERIVED into
    ``server_accepts_event_metadata_keys`` rather than counted in a sentence —
    this docstring said "18-key" and a hand-typed count of the same set had
    already gone stale at 16 in auditor-questions.yaml.
    """
    top: set[str] = set()
    meta: set[str] = set()
    notes: list[str] = []
    aliases = _import_aliases(tree)

    for node in ast.walk(tree):
        # payload = { ... }
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Dict):
            if any(isinstance(t, ast.Name) and t.id == "payload" for t in node.targets):
                for key in node.value.keys:
                    if isinstance(key, ast.Constant) and isinstance(key.value, str):
                        top.add(key.value)
        # payload["k"] = v   and   payload.setdefault(...)["k"] = v
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if not isinstance(target, ast.Subscript):
                    continue
                if not (isinstance(target.slice, ast.Constant)
                        and isinstance(target.slice.value, str)):
                    continue
                key = target.slice.value
                base = target.value
                if isinstance(base, ast.Name) and base.id == "payload":
                    top.add(key)
                elif (isinstance(base, ast.Call)
                      and isinstance(base.func, ast.Attribute)
                      and base.func.attr == "setdefault"
                      and isinstance(base.func.value, ast.Name)
                      and base.func.value.id == "payload"):
                    top.add(_const_arg(base))
                    meta.add(key)
        # meta["k"] = v — the local that becomes payload["event_metadata"]
        if isinstance(node, ast.Assign):
            for target in node.targets:
                if (isinstance(target, ast.Subscript)
                        and isinstance(target.value, ast.Name)
                        and target.value.id == "meta"
                        and isinstance(target.slice, ast.Constant)
                        and isinstance(target.slice.value, str)):
                    meta.add(target.slice.value)

        # meta.update(<module>.<func>()) — the fifth way in, resolved across files
        if (isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "update"
                and isinstance(node.func.value, ast.Name)
                and node.func.value.id == "meta"):
            arg = node.args[0] if node.args else None
            target = None
            if (isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute)
                    and isinstance(arg.func.value, ast.Name)):
                target = (arg.func.value.id, arg.func.attr)
            if target is None:
                notes.append(
                    f"client.py line {node.lineno}: meta.update(...) whose "
                    f"argument is not a <module>.<function>() call. Its keys are "
                    f"NOT in sdk_emits_event_metadata_keys.")
                continue
            local, func = target
            module = aliases.get(local, local)
            where = f"client.py line {node.lineno}: meta.update({local}.{func}())"
            alias_note = "" if module == local else f" (`{local}` aliases `{module}`)"
            source = sdk_dir / f"{module}.py"
            if not source.is_file():
                # A package is a real and different answer from a missing module.
                if (sdk_dir / module / "__init__.py").is_file():
                    package = "a package whose __init__ this walker does not follow"
                else:
                    package = "not a module in sdk/src/foxy_audit/"
                notes.append(
                    f"{where}{alias_note} — {module} is {package}, so its keys "
                    f"are NOT in sdk_emits_event_metadata_keys.")
                continue
            # ⚠ DEGRADE TO A NOTE, NEVER ABORT — AND THAT MEANS THE READ TOO.
            # An unguarded parse here let a syntax error in a SECOND file take
            # down all four collectors, while every other unresolvable shape in
            # this function degrades to a note. The first fix wrapped the parse
            # and left `read_text` INSIDE a `try` that caught `SyntaxError`
            # alone, so a PEP-263 latin-1 module — legal Python under its own
            # declared encoding — raised `UnicodeDecodeError` and aborted the run
            # anyway, directly beneath this comment. Measured with a real one.
            #
            # ⚠ NEITHER NOTE CARRIES SOURCE TEXT, and each avoids it differently.
            # `SyntaxError.text` is the offending SOURCE LINE and is never used;
            # putting it here would copy a line of SDK source into a dated
            # control artefact that gets filed as evidence. `msg` is a CPython
            # diagnostic — it can name a single offending character, so it is not
            # quite "fixed", but it is never a line. For the decode failure,
            # `str(exc)` would quote the offending BYTE, so this reports
            # `reason` and `start` instead: a category and an offset, no source
            # at all. A reader who needs the line has the repository.
            try:
                text = source.read_text(encoding="utf-8")
            except UnicodeDecodeError as exc:
                notes.append(
                    f"{where}{alias_note} — {module}.py is not valid UTF-8 "
                    f"({exc.reason} at byte {exc.start}); this collector reads "
                    f"UTF-8 and does not honour a PEP-263 encoding declaration, "
                    f"so its keys are NOT in sdk_emits_event_metadata_keys.")
                continue
            except OSError as exc:
                notes.append(
                    f"{where}{alias_note} — {module}.py could not be read "
                    f"({exc.strerror}), so its keys are NOT in "
                    f"sdk_emits_event_metadata_keys.")
                continue
            try:
                parsed = ast.parse(text)
            except SyntaxError as exc:
                # `lineno` is None for a whole-source refusal such as "source
                # code string cannot contain null bytes"; "at line None" reads
                # like a bug in this collector rather than a fact about the file.
                at = f" at line {exc.lineno}" if exc.lineno is not None else ""
                notes.append(
                    f"{where}{alias_note} — {module}.py does not parse "
                    f"({exc.msg}{at}), so its keys are NOT in "
                    f"sdk_emits_event_metadata_keys.")
                continue
            except ValueError as exc:
                # ⚠ DEFENSIVE, AND THIS COMMENT USED TO CLAIM A REASON THAT IS
                # FALSE. It said `ast.parse` raises a bare ValueError for source
                # containing a NUL byte. It does not: on CPython 3.13 and 3.14
                # that is a `SyntaxError` with `msg="source code string cannot
                # contain null bytes"` and `lineno=None` — caught by the branch
                # above, which is what the `at` guard there is for. Measured;
                # raised by security-review on this branch, which fuzzed
                # `ast.parse` over 300k sources on both versions and never once
                # entered this branch.
                #
                # It stays anyway, and not from superstition: the only bare
                # ValueError anyone could produce is `UnicodeEncodeError` (a
                # ValueError subclass) from a lone surrogate, which strict
                # `read_text` refuses before it can get here. So the branch is
                # unreachable TODAY, on TWO interpreters — a version-pinned fact,
                # not a language guarantee. Deleting it would make a future
                # CPython that routes something here abort all four collectors,
                # which is precisely the defect this whole block exists to fix.
                # Six lines to keep "degrade to a note, never abort" true by
                # construction rather than by a CPython release note.
                notes.append(
                    f"{where}{alias_note} — {module}.py could not be parsed "
                    f"({exc}), so its keys are NOT in "
                    f"sdk_emits_event_metadata_keys.")
                continue
            resolved = _returned_dict_keys(parsed, func)
            if resolved is None:
                notes.append(
                    f"{where}{alias_note} — {module}.py has no function named "
                    f"{func!r} that this walker can read. A rename left behind an "
                    f"assignment alias, a re-export, or a name built at runtime "
                    f"all look like this; its keys are NOT in "
                    f"sdk_emits_event_metadata_keys.")
                continue
            found, complete = resolved
            meta |= found
            if not complete:
                notes.append(
                    f"{where}{alias_note} — {module}.{func} has a return this "
                    f"walker could not read as a dict literal, so the "
                    f"{len(found)} key(s) read from it are not a complete list"
                    f"{'' if found else ' — and zero read is not evidence it sends none'}.")

    top.discard("")
    meta.discard("")
    return sorted(top), sorted(meta), notes


def _const_arg(call: ast.Call) -> str:
    if call.args and isinstance(call.args[0], ast.Constant):
        value = call.args[0].value
        return value if isinstance(value, str) else ""
    return ""


def _model_fields(path: pathlib.Path, class_name: str) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == class_name:
            return [s.target.id for s in node.body
                    if isinstance(s, ast.AnnAssign) and isinstance(s.target, ast.Name)]
    raise SystemExit(f"{path}: no class {class_name}. The collector reads a class "
                     f"that has been renamed or moved; fix the collector.")


def _module_strings(tree: ast.Module, name: str, path) -> list:
    """A module-level ``NAME = ("a", "b", ...)`` read as its strings, or a SystemExit naming it."""
    for node in tree.body:
        if (isinstance(node, ast.Assign) and len(node.targets) == 1
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == name):
            value = ast.literal_eval(node.value)
            if isinstance(value, (tuple, list, set, frozenset)) and all(isinstance(v, str) for v in value):
                return list(value)
    raise SystemExit(f"{path}: the allowlist unpacks `{name}`, which is not a module-level tuple of strings; "
                     f"fix the collector.")


def _metadata_allowlist(path: pathlib.Path, validator: str) -> list[str]:
    """The ``allowed`` set literal inside ``LogIngest``'s metadata validator.

    The other half of the drift comparison this collector already makes for
    top-level fields, and the key fact about ``event_metadata``: unlike the
    payload root — where pydantic's default ``extra='ignore'`` DROPS an unknown
    field silently — an unknown key here makes the validator reject the WHOLE
    request. Derived rather than restated because a hand-typed count of it has
    already gone stale: auditor-questions.yaml said 16 when the literal held 18.
    """
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if not (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name == validator):
            continue
        for inner in ast.walk(node):
            if (isinstance(inner, ast.Assign) and isinstance(inner.value, ast.Set)
                    and any(isinstance(t, ast.Name) and t.id == "allowed"
                            for t in inner.targets)):
                keys = []
                for e in inner.value.elts:
                    if isinstance(e, ast.Constant) and isinstance(e.value, str):
                        keys.append(e.value)
                    elif isinstance(e, ast.Starred) and isinstance(e.value, ast.Name):
                        # L56 rework 1 (R8) · `*EGRESS_KEYS`: the module's own tuple of literals.
                        keys.extend(_module_strings(tree, e.value.id, path))
                return sorted(keys)
    raise SystemExit(
        f"{path}: no `allowed` set inside {validator}. The collector reads a "
        f"validator that has been renamed or restructured; fix the collector.")


def collect_wire_contract() -> dict:
    """The closed field list that leaves a customer's process, derived by AST.

    Content-blindness is the product's first hard rule and the only thing that
    can break it silently is a NEW FIELD. So this reports the set, not a verdict
    about the set.

    ⚠ **Three limits, all of which have to be read with the artefact.**

    1. **A field-name test is not a content test.** This collector proves that
       no field is *named* like content and that the set has not grown. A field
       called ``policy_tag`` carrying a prompt would pass it. What actually
       enforces content-blindness is the SDK code plus
       ``sdk/tests/test_policy_truth_1_9_0.py::test_the_wire_gains_no_field_and_loses_none``,
       which drives a real call across five mode/shape combinations and compares
       the captured payload. This is a drift detector standing beside that
       guard, not a replacement for it.
    2. **The two ``server_accepts*`` keys read the private backend.**
       ``server_accepts`` (``LogIngest``'s fields) and
       ``server_accepts_event_metadata_keys`` (the ``event_metadata`` allowlist)
       are both derived from a repository no auditor can see, where ``sdk_emits``
       comes from the SDK that ships on PyPI and anyone can inspect. Both sides
       are reported because the pair is what shows the server's allowlist is not
       wider than the client's output — but only one side of each pair is
       independently checkable, and saying so is the point of this limit.
    3. **``sdk_emits_event_metadata_keys`` IS NOT COMPLETE, AND THIS DOCSTRING
       USED TO IMPLY IT WAS.** The caller's own metadata dict is forwarded into
       ``event_metadata``, so its keys cannot be enumerated from source at all.
       ``event_metadata_keys_that_no_ast_can_enumerate`` states that in the
       artefact, and ``event_metadata_shapes_not_resolved`` names any
       ``meta.update()`` this walker could not follow — a module it cannot
       resolve, a file that does not parse, or a name that is not a module-level
       function. The top-level ``sdk_emits`` list has no such hole — nothing
       forwards a caller's dict into the payload root. ⚠ So
       ``event_metadata_emitted_but_not_accepted`` being empty means "none of the
       keys this walker COULD enumerate is outside the server's allowlist", which
       is weaker than "no key the SDK can send is outside it". The server is what
       makes the stronger statement true, by rejecting the request.
    """
    sdk_dir = ROOT / "sdk" / "src" / "foxy_audit"
    client = sdk_dir / "client.py"
    emits, meta_keys, unresolved = _payload_keys(
        ast.parse(client.read_text(encoding="utf-8")), sdk_dir)
    schemas = ROOT / "backend" / "app" / "schemas.py"
    accepts = _model_fields(schemas, "LogIngest")
    meta_accepts = _metadata_allowlist(schemas, "_metadata_is_content_blind")

    flagged = sorted(f for f in set(emits) | set(meta_keys) | set(accepts)
                     | set(meta_accepts) if _looks_like_content(f))
    return {
        "sdk_emits": emits,
        "sdk_emits_event_metadata_keys": meta_keys,
        "event_metadata_shapes_not_resolved": unresolved or None,
        "event_metadata_keys_that_no_ast_can_enumerate": (
            "client.py's `meta = _reserve_provenance(metadata)` forwards the "
            "CALLER's own metadata dict minus the reserved keys, so those keys "
            "are arbitrary by construction and sdk_emits_event_metadata_keys is "
            "NOT a complete list of what can arrive in event_metadata. "
            "`_metadata(kwargs, response)` likewise builds from an allowlist "
            "tuple and from adapters.response_metadata(). What bounds "
            "event_metadata at the wire is the server: LogIngest's "
            "`_metadata_is_content_blind` validates it against the allowlist in "
            "server_accepts_event_metadata_keys -- DERIVED into this artefact, "
            "not counted in this sentence -- and rejects the WHOLE request on any "
            "other key, measured rather than assumed. ⚠ THIS SENTENCE SAID "
            "\"an 18-key allowlist\" UNTIL THE KEY EXISTED, which is the same "
            "hand-typed count that had already gone stale at 16 in "
            "auditor-questions.yaml. This field exists so the limit is read with "
            "the artefact rather than inferred from its absence."),
        "server_accepts": accepts,
        "server_accepts_event_metadata_keys": meta_accepts,
        "accepted_but_never_emitted": sorted(set(accepts) - set(emits)),
        "emitted_but_not_accepted": sorted(set(emits) - set(accepts)),
        # The same comparison for event_metadata, which until now had none. The
        # consequence differs sharply from the top-level one: a key here that the
        # validator does not allow loses the WHOLE BATCH to a 422, where an
        # unknown top-level field is dropped in silence.
        "event_metadata_emitted_but_not_accepted": sorted(
            set(meta_keys) - set(meta_accepts)),
        "content_named_fields": flagged,
        "sources": {
            "sdk_emits": "sdk/src/foxy_audit/client.py (public — PyPI foxy-audit)",
            "sdk_emits_event_metadata_keys":
                "sdk/src/foxy_audit/client.py, plus any module a "
                "meta.update(<module>.<function>()) resolves to under "
                "sdk/src/foxy_audit/ (public — PyPI foxy-audit)",
            "server_accepts": "backend/app/schemas.py::LogIngest (private)",
            "server_accepts_event_metadata_keys":
                "backend/app/schemas.py::LogIngest._metadata_is_content_blind "
                "(private)",
        },
        "reading": (
            "content_named_fields must be empty. emitted_but_not_accepted must "
            "be empty -- and READ WHY CAREFULLY, because it is not the reason "
            "this key used to give. It said the backend 422s such a batch. IT "
            "DOES NOT: backend/app/schemas.py's LogIngest declares no "
            "model_config, so pydantic's default extra='ignore' applies and an "
            "unknown top-level field is DROPPED WITHOUT ERROR (measured against "
            "pydantic 2.13.4). The silent drop is the worse failure and the one "
            "that actually happens: a client emitting a field the server does "
            "not model gets 202 and believes it recorded something the ledger "
            "never held. So this key is a DRIFT DETECTOR, not a report of a "
            "rejection -- nothing at ingest will tell you, which is exactly why "
            "it is derived here. accepted_but_never_emitted "
            "is allowed — the ingest allowlist has only ever grown, so it is "
            "wider than any one client version. "
            "event_metadata_emitted_but_not_accepted must be empty, AND ITS "
            "FAILURE MODE IS THE OPPOSITE ONE: event_metadata is checked by "
            "LogIngest's _metadata_is_content_blind against "
            "server_accepts_event_metadata_keys, and an unknown key there makes "
            "the validator reject the WHOLE REQUEST -- `payload: List[LogIngest]` "
            "validates as one unit, so one bad key loses the batch. Shipping an "
            "SDK that sends a key before the backend allowing it is deployed is "
            "therefore a hard outage on exactly the guarded events that matter "
            "most, which is why this key is derived on both sides. ⚠ BEING IN "
            "THAT LIST IS NECESSARY AND NOT SUFFICIENT: policy_tag_raw must also "
            "fold back to the row's own policy_tag, and system_id has its own "
            "constraint, so a key count does not tell you a value will be "
            "accepted."),
    }


# ── collector 3 · migration history ───────────────────────────────────────────

_REV = re.compile(r"^revision(?::\s*str)?\s*=\s*['\"]([^'\"]+)['\"]", re.M)
_DOWN = re.compile(r"^down_revision(?::\s*[^=]+)?\s*=\s*(?:['\"]([^'\"]+)['\"]|None)", re.M)


def collect_migration_head() -> dict:
    """One head, no cycles, no orphans — parsed out of the revision files.

    ⚠ CI ALREADY CHECKS THE HEAD COUNT, AND THIS DOCSTRING USED TO SAY IT DID
    NOT. The claim came from grepping ``backend/tests`` for ``heads()``, which the
    check does not call. What actually runs:
    ``backend/tests/integration/conftest.py``'s session-scoped autouse
    ``_migrate`` fixture shells out to ``python -m alembic upgrade head`` with
    ``check=True``, and ci.yml's ``backend-integration`` job runs that suite on a
    pull request that changes the backend, in the monthly run and on dispatch
    (never on a push since #357; MAIN's gate runs it before every merge).
    Measured against alembic 1.18.5 on
    a copy of ``backend/migrations``: a second head makes
    ``ScriptDirectory._upgrade_revs("head", ...)`` — the resolution
    ``alembic.command.upgrade`` performs — raise ``CommandError: Multiple head
    revisions are present``, and a ``down_revision`` naming a revision that is not
    present raises ``KeyError``. Either exits non-zero, ``check=True`` raises, and
    the integration session errors before its first test.

    SO WHY RUN THIS AT ALL. A green CI run says the graph resolved and says
    nothing else. This says WHAT the graph is — the base set, the chain length,
    files that did not parse, and two files sharing one revision id, which alembic
    only WARNS about. It is also inspectable months later, which a passing job
    that printed nothing is not.
    """
    versions = ROOT / "backend" / "migrations" / "versions"
    edges: dict[str, str | None] = {}
    seen_in: dict[str, list[str]] = {}
    unparsed = []
    for path in sorted(versions.glob("*.py")):
        text = path.read_text(encoding="utf-8")
        rev, down = _REV.search(text), _DOWN.search(text)
        if not rev or not down:
            unparsed.append(path.name)
            continue
        # ⚠ TRACK COLLISIONS OR THE READING CAN BE SATISFIED BY A BROKEN TREE.
        # `edges[rev] = down` collapses two files sharing one revision id into a
        # single key, so head_count could read 1 while alembic warns "Revision
        # <id> is present more than once" and resolution goes wrong. unparsed was
        # already tracked for the same reason; this is the other way a file can
        # be on disk and absent from the graph.
        seen_in.setdefault(rev.group(1), []).append(path.name)
        edges[rev.group(1)] = down.group(1)      # None when the literal was None

    collisions = {rev: files for rev, files in seen_in.items() if len(files) > 1}

    parents = {d for d in edges.values() if d}
    heads = sorted(r for r in edges if r not in parents)
    bases = sorted(r for r, d in edges.items() if d is None)
    dangling = sorted(d for d in parents if d not in edges)

    # Walk from each head to prove there is no cycle and measure the chain.
    depths = {}
    for head in heads:
        seen, cursor, depth = set(), head, 0
        while cursor is not None and cursor in edges and cursor not in seen:
            seen.add(cursor)
            cursor = edges[cursor]
            depth += 1
        depths[head] = depth

    return {
        "directory": "backend/migrations/versions",
        "revision_files": len(list(versions.glob("*.py"))),
        "revisions_parsed": len(edges),
        "files_not_parsed": unparsed or None,
        "duplicate_revision_ids": collisions or None,
        "heads": heads,
        "head_count": len(heads),
        "bases": bases,
        "dangling_down_revisions": dangling or None,
        "chain_length_from_head": depths,
        "enforced_by": (
            "backend/tests/integration/conftest.py's `_migrate` fixture runs "
            "`python -m alembic upgrade head` with check=True, and ci.yml's "
            "`backend-integration` job runs that suite on a pull request that "
            "changes the backend, in the monthly run and on dispatch, never on a "
            "push (#357); MAIN's gate runs it before every merge. A branched history therefore errors the "
            "integration session before its first test -- it is not a deploy-time "
            "failure. This artefact records WHAT the graph is; CI records that it "
            "resolved."),
        "reading": (
            "head_count must be 1: a second head is a branched history, which "
            "alembic refuses to resolve. revision_files must equal "
            "revisions_parsed when files_not_parsed is null -- which is the "
            "healthy shape and the one it has today -- and revisions_parsed plus "
            "its length otherwise; the key follows the same null-means-nothing-"
            "to-report idiom as the two below rather than emitting an empty "
            "list, so read it as `len(files_not_parsed or [])`. "
            "duplicate_revision_ids must be null -- two files sharing one id "
            "collapse into one node here and alembic only WARNS about them, so "
            "without this key the other numbers could all read clean over a tree "
            "that does not resolve. chain_length_from_head equal to "
            "revisions_parsed means the walk reached every revision, so there is "
            "no detached segment."),
    }


# ── collector 4 · the crosswalk's own posture ─────────────────────────────────

def collect_crosswalk_posture() -> dict:
    """Status tallies over the crosswalk and the control register, by parsing.

    ⚠ **Derived, never hand-counted.** Every count in ``docs/compliance`` that
    was ever typed by a person has been wrong at least once; the README says so
    about its own 60/40/5, and the phase this collector belongs to was handed a
    figure to re-derive rather than trust. So the numbers live here, in a
    function, and ``tests/sale_page/test_c4_controls.py`` recomputes them.

    This is the closest thing in the programme to SOC 2 CC4.1 — an evaluation of
    whether the controls are present and functioning. **One snapshot is not an
    ongoing evaluation**, which is why ``SOC2-013`` stays ``gap``; a series of
    them, dated, is the beginning of the observation window CC4.1 wants and
    nothing had started one before this file existed.
    """
    from collections import Counter

    def load(name):
        return yaml.safe_load((ROOT / "docs" / "compliance" / name)
                              .read_text(encoding="utf-8"))

    crosswalk = load("crosswalk.yaml")
    rows = crosswalk["rows"]
    controls_path = ROOT / "docs" / "compliance" / "controls.yaml"
    controls = (yaml.safe_load(controls_path.read_text(encoding="utf-8"))["controls"]
                if controls_path.exists() else [])

    cited = Counter()
    for control in controls:
        for row_id in control.get("crosswalk_rows") or []:
            cited[row_id] += 1
    known = {r["id"] for r in rows}

    return {
        "crosswalk": {
            "rows": len(rows),
            "by_status": dict(sorted(Counter(r["status"] for r in rows).items())),
            "by_regime": dict(sorted(Counter(r["regime"] for r in rows).items())),
            "clause_tbd": sorted(r["id"] for r in rows if str(r.get("clause")) == "TBD"),
        },
        "controls": {
            "count": len(controls),
            "by_status": dict(sorted(Counter(c["status"] for c in controls).items())),
            "self_evidencing": sorted(c["id"] for c in controls
                                      if c.get("self_evidencing")),
        },
        "coverage": {
            # ⚠ INTERSECTED WITH `known`, NOT len(cited). A Counter of every id a
            # control names includes ids that are not rows, so one bad citation
            # made this key count it while rows_cited_by_no_control did not
            # shrink -- and cited + uncited walked past the 105 rows that exist.
            # The key says ROWS; it now counts rows.
            "rows_cited_by_a_control": len(set(cited) & known),
            "rows_cited_by_no_control": sorted(known - set(cited)),
            "cited_ids_that_are_not_rows": sorted(set(cited) - known),
        },
        "reading": (
            "by_status must show zero `met`: met requires named evidence a "
            "third party could inspect and no such artefact exists yet. "
            "rows_cited_by_a_control plus the length of rows_cited_by_no_control "
            "must equal the row count -- they are a partition of the crosswalk, "
            "and an id a control names that is not a row belongs to neither side "
            "of it. cited_ids_that_are_not_rows must be empty — a control citing a "
            "row id that does not resolve is the drift this collector and "
            "test_c4_controls.py both exist to catch."),
    }


COLLECTORS = {
    "ci-gates": collect_ci_gates,
    "wire-contract": collect_wire_contract,
    "migration-head": collect_migration_head,
    "crosswalk-posture": collect_crosswalk_posture,
}


# ── the runner ────────────────────────────────────────────────────────────────

def _commit() -> str | None:
    """The commit the artefact describes. ``git rev-parse`` is the only
    subprocess in this file and it reads."""
    try:
        out = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"],
                             capture_output=True, text=True, timeout=15)
    except (OSError, subprocess.SubprocessError):               # pragma: no cover
        return None
    return out.stdout.strip() or None if out.returncode == 0 else None


def _envelope(name: str, observations: dict) -> dict:
    now = _dt.datetime.now(_dt.timezone.utc)
    return {
        "collector": name,
        "collected_at": now.replace(microsecond=0).isoformat().replace("+00:00", "Z"),
        "repo_commit": _commit(),
        "produced_by": "docs/compliance/scripts/collect_evidence.py",
        "what_this_is": (
            "An internal working paper: a dated snapshot of a fact this "
            "repository states about itself, derived by parsing. It is NOT "
            "evidence a third party could obtain and inspect unless its own "
            "`sources` say the subject is public — see docs/compliance/README.md "
            "on `control` vs `evidence`."),
        "observations": observations,
    }


def _display(target: pathlib.Path) -> str:
    """Repo-relative when it can be, absolute when it cannot. See `--out` below."""
    try:
        return str(target.relative_to(ROOT))
    except ValueError:
        return str(target)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("collectors", nargs="*", metavar="COLLECTOR",
                        help="one or more of: " + ", ".join(COLLECTORS))
    parser.add_argument("--list", action="store_true", help="name the collectors and exit")
    parser.add_argument("--check", action="store_true",
                        help="run every collector and print, writing nothing")
    parser.add_argument("--out", type=pathlib.Path, default=OUT_DIR,
                        help=f"output directory (default {OUT_DIR.relative_to(ROOT)})")
    # ⚠ `--out` OUTSIDE THE REPO USED TO WRITE THE FILE AND THEN CRASH.
    # `target.relative_to(ROOT)` raises ValueError for any path that is not under
    # the repository, so `--out /tmp/whatever` produced the artefact, exited 1,
    # and printed a traceback instead of the path it had just written. A caller
    # gating on the exit code -- which is exactly what the ci.yml step this
    # phase keeps recommending would be -- would have read a successful
    # collection as a failure. `_display` is the fix and it is a display concern
    # only; nothing about the artefact depended on it.
    args = parser.parse_args(argv)

    # ⚠ THE ARTEFACT IS UTF-8 AND `--check` PRINTS IT, SO stdout MUST BE TOO.
    # The files are written with encoding="utf-8"; stdout on a Windows console
    # defaults to cp1252, which has no U+26A0. So a WARNING SIGN in any emitted
    # string -- the character this folder's house style uses for every caveat --
    # crashed `--check` with a UnicodeEncodeError while `--out` wrote the same
    # bytes happily. Every reading had been accidentally ASCII-except-em-dash
    # (cp1252 has the em dash), so the trap was armed and unsprung until round 5
    # put a caveat marker in one. Fixed at the stream rather than by rationing
    # characters in the readings, because the next caveat would re-arm it.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    if args.list:
        for name, fn in COLLECTORS.items():
            print(f"{name:20} {(fn.__doc__ or '').strip().splitlines()[0]}")
        return 0

    wanted = args.collectors or list(COLLECTORS)
    unknown = [n for n in wanted if n not in COLLECTORS]
    if unknown:
        parser.error(f"unknown collector(s) {unknown}; try --list")

    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%d")
    for name in wanted:
        artefact = _envelope(name, COLLECTORS[name]())
        blob = json.dumps(artefact, indent=2, ensure_ascii=False, sort_keys=False)
        target = args.out / f"{name}-{stamp}.json"
        _refuse_if_secret_shaped(blob, str(target))
        if args.check:
            print(blob)
            continue
        args.out.mkdir(parents=True, exist_ok=True)
        target.write_text(blob + "\n", encoding="utf-8")
        print(f"wrote {_display(target)}")
    return 0


if __name__ == "__main__":                                      # pragma: no cover
    raise SystemExit(main())
