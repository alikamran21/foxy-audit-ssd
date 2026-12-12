"""#317 · The Compliance Passport's arithmetic must match its own fine print.

WHY THIS FILE EXISTS AT ALL. Before it, **nothing in `backend/tests/` mentioned
`compliance_rate`** — measured. The passport suite asserted enforcement counts,
CSS escaping, document structure and the chain seal, and every one of those tests
passed with the headline figure computed wrongly in either direction. The defect
#317 records survived a year of green tests because no test ever read the number
the whole document is built around.

WHAT IT PINS. The Compliant figure is `total_events` minus every event that is
**not a compliant pass**, and the three reasons an event is not one are named and
counted apart:

  * a **breach** — a judge made a finding;
  * an **evaluator that could not determine** — a judge was reached and returned
    nothing usable, or none could be reached and no deterministic verdict
    replaced it;
  * an **escalation** — a judge deliberately handed the event to a person.

⚠ THE FIRST TEST FAILS ON THE FORMULA THAT SHIPPED UNTIL 2026-09-09.
`total - breaches - escalations` scores the six-event period below as 4 compliant
and 66.7%; the correct answer is 3 and 50.0%. Falsified against `cefe4fa` by
reverting `passport.py` alone: the assertions on the Compliant figure and the
rate both fail, which is the whole point of writing it.

⚠ AND THE LAST TEST IS NOT REDUNDANT WITH THE FIRST. The fix could have been
written as `total - breaches - unknowns - escalations`, which is wrong in a way
no ordinary period reveals: `breach_events` reads `policy_breach` and
`unknown_evaluator_events` reads `decision`, and one stored row can satisfy both,
so subtracting three tallies excludes that row twice and can print a NEGATIVE
Compliant figure to an auditor.

⚠ Not, as it happens, via `judge_fail_closed` — its `_fallback` returns exactly
that pair, but `worker._grade_one` replaces the whole verdict with the
deterministic engine's before it is written; and since #326 (2026-09-21) the
switch's own rows are human_review with `policy_breach` as the rules said, or a
rules breach kept as a breach — never the pair. The reachable
route is an ordinary judge answer, which is what the last test uses.
"""

from __future__ import annotations

import hashlib
import re
import sys

import pytest

from app.db import SessionLocal
from app.schemas import Verdict

_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731


# ── Reading the rendered document ────────────────────────────────────────────
# /v1/passport returns a PDF and nothing else, so the document is captured from
# the renderer's input exactly as the rest of the passport suite does it.
@pytest.fixture
def rendered(monkeypatch):
    captured: dict = {}

    class _FakeHTML:
        def __init__(self, string=None, **kw):
            captured["html"] = string

        def write_pdf(self):
            return b"%PDF-1.7\nstub\n%%EOF"

    fake = type(sys)("weasyprint")
    fake.HTML = _FakeHTML
    monkeypatch.setitem(sys.modules, "weasyprint", fake)
    return captured


def _figure(html: str, label: str) -> str:
    """The value of one <div class="fig"> tile, found by its label."""
    m = re.search(
        r'<div class="v">([^<]*)</div><div class="l">' + re.escape(label) + "</div>",
        html)
    assert m, f"no {label!r} figure in the rendered passport"
    return m.group(1).strip()


def _line(html: str, label: str) -> str:
    """The value of one <dt>/<dd> pair, found by its term."""
    m = re.search(r"<dt>" + re.escape(label) + r"</dt><dd>([^<]*)</dd>", html)
    assert m, f"no {label!r} line in the rendered passport"
    return m.group(1).strip()


def _ingest(client, org, seed: str, tag: str = "chat") -> None:
    body = {"prompt_hash": _h(f"p-{seed}"), "response_hash": _h(f"r-{seed}"),
            "token_count": 10, "policy_tag": tag}
    assert client.post("/v1/logs/batch", headers=org["auth"],
                       json=[body]).status_code == 202


def _grade(monkeypatch, verdict_for) -> None:
    """Grade every pending row; the judge's answer comes from verdict_for(meta)."""
    from app import worker as workermod
    monkeypatch.setattr(
        workermod.gemini, "evaluate",
        lambda meta, policy_config=None, history=None, api_key=None, model=None:
            verdict_for(meta))
    db = SessionLocal()
    try:
        for row in workermod._claim_batch(db, 100, 300):
            workermod._grade_one(db, row)
    finally:
        db.close()


# #373 · every constant carries graded_by="ai", as a provider's success path
# stamps it. Without it the worker stored graded_by=None and the rendered
# Passport read "Grader not recorded: 11" — the line reserved for rows graded
# before the column existed — so the "What graded these events" block was
# never exercised by this file at all.
_BREACH = Verdict(policy_breach=True, decision="breach", risk_score=90,
                  reason="a social security number appears in the prompt metadata",
                  rules=["phi.ssn"], graded_by="ai")
_ESCALATED = Verdict(policy_breach=False, decision="human_review", risk_score=55,
                     reason="a clinical tag on a finance policy — unclear which applies",
                     rules=[], graded_by="ai")
# Self-contradictory, so `judge.validate` quarantines it: policy_breach set with a
# clean decision. This is how a real evaluator-unknown row is produced.
_UNUSABLE = Verdict(policy_breach=True, decision="clean", risk_score=40,
                    reason="the metadata is ambiguous and this answer is not usable",
                    rules=[], graded_by="ai")
_CLEAN = Verdict(policy_breach=False, decision="clean", risk_score=1,
                 reason="metadata looks ordinary for this policy tag", rules=[],
                 graded_by="ai")


def test_compliant_excludes_breaches_unknowns_and_escalations_alike(
        make_org, client, monkeypatch, configure_judge, rendered):
    """Six events, one of each non-pass kind, three ordinary ones.

    Compliant is 3 and the rate is 50.0%. The formula that shipped until
    2026-09-09 answers 4 and 66.7%, because it subtracted nothing for the event
    the evaluator could not determine while the fine print two inches below the
    figure said those events are "never counted as a compliant pass".
    """
    org = make_org(access="demo")
    configure_judge(org["org_id"])

    for seed, tag in (("brk", "breach"), ("esc", "escalate"), ("unk", "murky"),
                      ("ok1", "chat"), ("ok2", "chat"), ("ok3", "chat")):
        _ingest(client, org, seed, tag)

    _grade(monkeypatch, lambda meta: {
        "breach": _BREACH, "escalate": _ESCALATED, "murky": _UNUSABLE,
    }.get(meta["policy_tag"], _CLEAN))

    assert client.post("/v1/passport", headers=org["auth"]).status_code == 200
    html = rendered["html"]

    assert _figure(html, "Total events") == "6"
    # ⚠ 4 under the old formula. This single assertion is the issue.
    assert _figure(html, "Compliant") == "3"
    assert _figure(html, "Breaches") == "1"
    assert _figure(html, "Compliance rate") == "50.0%"

    # Each exclusion named, and named for its own reason — an auditor must be
    # able to see WHY three events were held back, not just that they were.
    assert _line(html, "Breaches") == "1"
    assert _line(html, "Evaluator Could Not Determine") == "1"
    assert _line(html, "Escalated for Human Review") == "1"

    # And the document still says out loud what it now actually does.
    assert "never counted as a compliant pass" in html
    assert "not counted as compliant" in html

    # #373 · and the grader is recorded for every row: the constants above
    # stamp graded_by, so the "not recorded" line — for rows older than the
    # column — must not appear. Five, not six: the quarantined answer is
    # re-stamped graded_by="none" by judge._quarantine, and a refused answer
    # is not an AI grade.
    assert "Grader not recorded" not in html
    assert _line(html, "Graded by an AI model") == "5"


@pytest.mark.parametrize("tag,label", [
    ("breach", "Breaches"),
    ("murky", "Evaluator Could Not Determine"),
    ("escalate", "Escalated for Human Review"),
])
def test_each_kind_is_excluded_on_its_own(
        make_org, client, monkeypatch, configure_judge, rendered, tag, label):
    """One non-pass event among two ordinary ones, one kind at a time.

    Run apart so no kind can be carried by another: with the old formula the
    `murky` case reports 3 compliant out of 3 and 100.0%, which is the document
    telling an auditor that an event nobody could grade was a compliant pass.
    """
    org = make_org(access="demo")
    configure_judge(org["org_id"])
    for seed, t in (("x", tag), ("ok1", "chat"), ("ok2", "chat")):
        _ingest(client, org, seed, t)
    _grade(monkeypatch, lambda meta: {
        "breach": _BREACH, "escalate": _ESCALATED, "murky": _UNUSABLE,
    }.get(meta["policy_tag"], _CLEAN))

    assert client.post("/v1/passport", headers=org["auth"]).status_code == 200
    html = rendered["html"]
    assert _figure(html, "Total events") == "3"
    assert _figure(html, "Compliant") == "2"
    assert _figure(html, "Compliance rate") == "66.7%"
    assert _line(html, label) == "1"


def test_a_row_that_is_both_a_breach_and_an_unknown_is_excluded_once(
        make_org, client, monkeypatch, configure_judge, rendered):
    """The tallies OVERLAP, so the figure may not be a subtraction of tallies.

    `judge.validate` returns any verdict whose decision is already `unknown`
    untouched, and `worker._grade_one` substitutes the deterministic engine only
    when the reason begins `evaluator_unavailable`. So a judge that sets the
    breach flag AND answers `unknown` for its own reason produces a row the
    ledger really does store, counted by BOTH `breach_events` and
    `unknown_evaluator_events`.

    ⚠ THIS IS THE TEST THE FIRST ONE CANNOT BE. The obvious way to write #317's
    fix — `total - breaches - unknowns - escalations` — passes every assertion
    above and fails here, scoring this three-event period as 1 compliant and
    33.3% by excluding one row twice. On a period made only of such rows it
    prints a NEGATIVE Compliant figure to an auditor. The two tests pin the
    arithmetic from opposite sides: the first fails on the formula that shipped,
    this one fails on the careless repair of it.
    """
    org = make_org(access="demo")
    configure_judge(org["org_id"])
    both = Verdict(policy_breach=True, decision="unknown", risk_score=70,
                   reason="a finding is indicated but the metadata cannot settle it",
                   rules=[])
    for seed, tag in (("both", "murky"), ("ok1", "chat"), ("ok2", "chat")):
        _ingest(client, org, seed, tag)
    _grade(monkeypatch,
           lambda meta: both if meta["policy_tag"] == "murky" else _CLEAN)

    assert client.post("/v1/passport", headers=org["auth"]).status_code == 200
    html = rendered["html"]

    total = int(_figure(html, "Total events"))
    compliant = int(_figure(html, "Compliant"))
    breaches = int(_line(html, "Breaches"))
    unknowns = int(_line(html, "Evaluator Could Not Determine"))
    escalations = int(_line(html, "Escalated for Human Review"))

    assert total == 3
    assert (breaches, unknowns, escalations) == (1, 1, 0)
    # One row, one exclusion — not two.
    assert compliant == 2
    assert _figure(html, "Compliance rate") == "66.7%"
    # The lines over-count the exclusions, which is why the figure cannot be
    # derived from them — and the document says so in its own fine print.
    assert breaches + unknowns + escalations > total - compliant
    assert "excluded" in html and "once" in html
    # Whatever the overlap, the figure stays readable as arithmetic.
    assert 0 <= compliant <= total


# ── #347 · a row nobody has graded is not a compliant pass ───────────────────

def test_ungraded_rows_are_not_counted_as_a_compliant_pass(
        make_org, client, rendered):
    """Three events ingested and NEVER graded.

    ⚠ AT 0d1d133 THIS RENDERED Total 3 / Compliant 3 / 100.0% — beside "Graded by
    an AI model: 0" and "Graded by deterministic rules only: 0". `rows` is not
    filtered by `grading_status` (it must not be: the chain segment this document
    seals is every row in the period), and the three exclusions all read the
    verdict, which on an ungraded row is empty. So #317's exact class survived the
    commit that fixed the rest of it, one column over.

    The honest answer is 0 compliant and 0.0%: nothing here has been assessed, so
    nothing here has passed.
    """
    org = make_org(access="demo")
    for seed in ("a", "b", "c"):
        _ingest(client, org, seed)

    assert client.post("/v1/passport", headers=org["auth"]).status_code == 200
    html = rendered["html"]

    assert _figure(html, "Total events") == "3"
    assert _figure(html, "Compliant") == "0"
    assert _figure(html, "Compliance rate") == "0.0%"
    assert _line(html, "Not Yet Graded (Pending or Failed)") == "3"
    # And the other three lines stay zero: an ungraded row is not a breach, not an
    # evaluator that could not determine, and not an escalation.
    assert _line(html, "Breaches") == "0"
    assert _line(html, "Evaluator Could Not Determine") == "0"
    assert _line(html, "Escalated for Human Review") == "0"
    # The page must say what the line means, because the figure MOVES: this is the
    # one exclusion a later re-issue legitimately reverses.
    assert "timing fact, not a fault" in html


def test_a_failed_grading_is_excluded_on_the_same_line_as_a_pending_one(
        make_org, client, rendered):
    """The owner's decision was pending AND failed, on one line.

    A row the grader gave up on is not "awaiting" anything, but for this figure
    the distinction does not matter — there is no verdict behind it either way,
    so it cannot justify a pass. Kept on one line rather than two so the
    exclusion list stays readable.
    """
    from sqlalchemy import text
    from app.db import engine

    org = make_org(access="demo")
    for seed in ("a", "b"):
        _ingest(client, org, seed)
    with engine.begin() as c:
        c.execute(text("UPDATE audit_logs SET grading_status = 'failed' "
                       "WHERE org_id = :o AND seq = 1"), {"o": org["org_id"]})

    assert client.post("/v1/passport", headers=org["auth"]).status_code == 200
    html = rendered["html"]
    assert _figure(html, "Total events") == "2"
    assert _line(html, "Not Yet Graded (Pending or Failed)") == "2"
    assert _figure(html, "Compliant") == "0"


def test_an_ungraded_row_beside_graded_ones_moves_only_its_own_share(
        make_org, client, monkeypatch, configure_judge, rendered):
    """Mixed period: the exclusion is per row, still, with a fourth reason added.

    Two clean graded rows, one breach, one ungraded. Compliant is 2 of 4 and the
    rate 50.0%. ⚠ Written as a mixed period because an all-ungraded period cannot
    distinguish per-row counting from tally subtraction — both give zero.
    """
    org = make_org(access="demo")
    configure_judge(org["org_id"])
    for seed, tag in (("brk", "breach"), ("ok1", "chat"), ("ok2", "chat")):
        _ingest(client, org, seed, tag)
    _grade(monkeypatch,
           lambda meta: _BREACH if meta["policy_tag"] == "breach" else _CLEAN)
    # Ingested AFTER grading ran, so the worker has never seen it.
    _ingest(client, org, "late")

    assert client.post("/v1/passport", headers=org["auth"]).status_code == 200
    html = rendered["html"]
    assert _figure(html, "Total events") == "4"
    assert _figure(html, "Compliant") == "2"
    assert _figure(html, "Compliance rate") == "50.0%"
    assert _line(html, "Breaches") == "1"
    assert _line(html, "Not Yet Graded (Pending or Failed)") == "1"
def test_the_formula_names_as_many_lines_as_the_list_has(
        make_org, client, rendered):
    """The prose that defines Compliant must count the exclusions correctly.

    ⚠ THIS IS THE BUG THE ROUND-2 REVIEW CAUGHT AND NO TEST DID. #347 added a
    fourth exclusion line and updated only the second half of the paragraph, so
    the definitional sentence still read "minus every event named in the three
    lines above" while four were listed — a self-contradicting paragraph
    understating the arithmetic, in the document a customer hands an auditor, on
    the branch whose whole purpose is removing exactly that. Every earlier guard
    passed: they check the FIGURES, and this is the sentence that explains them.

    So the number is derived from the rendered list rather than written down here.
    Adding a fifth exclusion without touching the prose fails this test.
    """
    org = make_org(access="demo")
    _ingest(client, org, "a")
    assert client.post("/v1/passport", headers=org["auth"]).status_code == 200
    html = rendered["html"]

    block = html[html.index("Excluded from"):html.index("Compliant is total events")]
    listed = block.count("<dt>")
    assert listed >= 4, f"the exclusion list lost lines: {listed}"

    # The template wraps its prose, so a phrase can straddle a newline and any
    # substring check has to collapse whitespace before looking.
    flat = " ".join(html.split())
    words = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six"}
    assert f"minus every event named in the {words[listed]} lines above" in flat, (
        f"the exclusion list has {listed} lines and the formula sentence does not "
        f'say "{words[listed]}" — the paragraph contradicts the list it describes')
    # The same count, in the sentence about overlapping lines further down.
    assert f"so the {words[listed]} lines may sum to more" in flat, (
        f"the overlap sentence does not say {words[listed]} either")
