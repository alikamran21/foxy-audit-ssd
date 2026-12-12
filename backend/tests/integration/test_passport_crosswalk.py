"""C3 · The Passport cites crosswalk clauses, and the citation must stay true.

⚠ READ THIS BEFORE ASSUMING THE DOCUMENT IS COVERED ELSEWHERE. The claims guard
that sweeps the product's surfaces for unbacked assertions **cannot see this
template**: its `meta.surfaces` is `["foxy-sale-page/", "foxy-dashboard/"]`, and
`compliance_passport.html` is named in the roster class's `not_reached`. The
backend integration tests are the ONLY guard the Compliance Passport has. This
file and `test_passport_compliance_rate.py` are it — there is no page-level
coverage of this document and nothing in this phase adds any.

WHAT IS GUARDED HERE. `passport._CROSSWALK_EVIDENCE` is a copy — it has to be,
because the backend image's build context is `backend/` (`COPY . .`), so
`docs/compliance/crosswalk.yaml` is not in the container and a renderer that read
it would work in this suite and raise in production. A copy drifts, and a
compliance document citing a clause number that has since been corrected or
withdrawn is worse than one citing none. So every field is reconciled against the
YAML here, where the file does exist.
"""

from __future__ import annotations

import hashlib
import pathlib
import sys

import pytest
import yaml

from app.routers.passport import _CROSSWALK_EVIDENCE, _cited_clauses

_REPO = pathlib.Path(__file__).resolve().parents[3]
_CROSSWALK = _REPO / "docs" / "compliance" / "crosswalk.yaml"


def _rows() -> dict[str, dict]:
    data = yaml.safe_load(_CROSSWALK.read_text(encoding="utf-8"))
    return {row["id"]: row for row in data["rows"]}


def test_the_crosswalk_file_is_where_this_guard_thinks_it_is() -> None:
    """Both assertions below are 'every cited row matches', which an empty parse
    satisfies just as well. Prove the file was found and read first."""
    assert _CROSSWALK.is_file(), f"crosswalk not found at {_CROSSWALK}"
    rows = _rows()
    assert len(rows) > 90, f"crosswalk parse looks wrong — {len(rows)} rows"
    assert _CROSSWALK_EVIDENCE, "the passport cites no clauses at all"


def test_every_clause_the_passport_cites_is_a_real_crosswalk_row() -> None:
    rows = _rows()
    missing = sorted(c["id"] for c in _CROSSWALK_EVIDENCE if c["id"] not in rows)
    assert not missing, (
        "the Compliance Passport cites crosswalk rows that do not exist — an "
        f"invented clause reference in a document handed to an auditor: {missing}")


@pytest.mark.parametrize("cited", _CROSSWALK_EVIDENCE,
                         ids=[c["id"] for c in _CROSSWALK_EVIDENCE])
def test_each_cited_clause_still_says_what_the_passport_says_it_says(cited) -> None:
    """Clause, status and requirement wording, against the row itself.

    The regime label is deliberately NOT compared verbatim: the crosswalk keys
    regimes as `PDPL_KSA` / `EU_AI_ACT`, and a document a human reads prints
    "Saudi PDPL" and "EU AI Act". The clause id is what identifies the row.
    """
    row = _rows()[cited["id"]]
    assert cited["clause"] == row["clause"], (
        f'{cited["id"]}: the passport prints clause {cited["clause"]!r} and the '
        f'crosswalk now says {row["clause"]!r}')
    assert cited["status"] == row["status"], (
        f'{cited["id"]}: the passport prints status {cited["status"]!r} and the '
        f'crosswalk now says {row["status"]!r} — the document must not lag the '
        f'assessment in either direction')
    # The shortened requirement must be the crosswalk's own words, never a
    # paraphrase that widens the claim.
    assert cited["requirement"].casefold() in (row["requirement"] or "").casefold(), (
        f'{cited["id"]}: "{cited["requirement"]}" is not a literal shortening of '
        f'the crosswalk requirement text')


def test_the_passport_never_upgrades_a_clause_to_met() -> None:
    """Zero `met` is the crosswalk's discipline, and a Passport does not earn one.

    This document is evidence that a control produced a record. It is not
    evidence that the record was reviewed, that a restore was tested, or that
    anything was certified — the gaps each cited row's own notes describe.
    """
    upgraded = sorted(c["id"] for c in _CROSSWALK_EVIDENCE if c["status"] != "partial")
    assert not upgraded, (
        f"a cited clause is no longer `partial` in the passport: {upgraded}. If "
        "the crosswalk itself changed, change it here too — but a Passport is "
        "not what closes a gap.")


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


def _h(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()


def _ingest(client, org, seed: str) -> None:
    assert client.post("/v1/logs/batch", headers=org["auth"], json=[{
        "prompt_hash": _h(f"p-{seed}"), "response_hash": _h(f"r-{seed}"),
        "token_count": 10, "policy_tag": "chat"}]).status_code == 202


def test_the_rendered_document_prints_the_clauses(make_org, client, rendered):
    """And it reaches the page — a constant nothing renders cites nothing."""
    org = make_org(access="demo")
    for seed in ("a", "b"):
        _ingest(client, org, seed)

    assert client.post("/v1/passport", headers=org["auth"]).status_code == 200
    html = rendered["html"]

    assert "What this evidences" in html
    for cited in _CROSSWALK_EVIDENCE:
        if cited["requires"] != "events":
            continue
        assert cited["clause"] in html, f'{cited["id"]} is cited but not rendered'
        assert cited["regime"] in html
    # Grouped by clause, which is the point of C3: the old document grouped its
    # evidence by the customer's own `policy_tag` and by nothing else, so it
    # never named an obligation.
    assert "<th>Clause</th>" in html


def test_an_empty_period_cites_no_clause_at_all(make_org, client, rendered):
    """#348.1 · evidence that does not exist bears on nothing.

    ⚠ AT 0d1d133 the section had no condition on it, so a Passport whose §06 read
    "NOT ASSESSED — no report-period events" still listed all thirteen clauses
    under "the obligations this document's evidence bears on" — HIPAA, PCI DSS and
    the EU AI Act declared evidenced by zero events, in a document handed to an
    auditor. The section stays (the document's shape should not change with its
    contents) and says the one true thing instead.
    """
    org = make_org()          # nothing ingested

    assert client.post("/v1/passport", headers=org["auth"]).status_code == 200
    html = rendered["html"]

    assert "What this evidences" in html
    assert "This report period produced no evidence" in html
    # Not one clause number anywhere in the document.
    for cited in _CROSSWALK_EVIDENCE:
        assert cited["clause"] not in html, (
            f'{cited["id"]} cited over an empty period')
    assert "<th>Clause</th>" not in html
    # And the seal really does say there was nothing — i.e. this is that period.
    assert "NOT ASSESSED" in html


# ── the gate itself, one rung below the rendered document ────────────────────
#
# ⚠ WHY THIS IS NOT AN END-TO-END TEST. The `policy_snapshots` gate cannot be
# reached through the ingest API: the server records a policy snapshot on every
# event it accepts, so any period with events has one. It IS reachable in a real
# ledger — pre-V3 rows carry none, which is what §05's own empty state is for —
# and the only way to reach it through the API would be to strip the metadata in
# the database, which necessarily breaks the chain hash and would make the test
# assert two unrelated things at once. So the filter is a named function and this
# calls it.

def test_a_clause_whose_evidence_the_period_lacks_is_dropped() -> None:
    """GDPR Art. 25 is cited against §05's policy configuration evidence.

    A period with events but no snapshot recorded does not evidence it, so the
    row is not cited.
    """
    snapshot_rows = [c for c in _CROSSWALK_EVIDENCE
                     if c["requires"] == "policy_snapshots"]
    assert snapshot_rows, "no clause is cited against policy snapshots any more"

    cited = _cited_clauses({"events": True, "policy_snapshots": False})
    ids = {c["id"] for c in cited}
    for row in snapshot_rows:
        assert row["id"] not in ids, (
            f'{row["id"]} cited with no policy snapshot in the period')
    # ... and everything that only needed events is still cited, so the gate is
    # selective rather than an off switch.
    assert ids == {c["id"] for c in _CROSSWALK_EVIDENCE
                   if c["requires"] == "events"}
    # The count the document prints as "A further N clause(s) ... omitted".
    assert len(_CROSSWALK_EVIDENCE) - len(cited) == len(snapshot_rows)


def test_an_empty_period_cites_nothing_and_a_full_one_cites_everything() -> None:
    assert _cited_clauses({"events": False, "policy_snapshots": False}) == []
    assert (_cited_clauses({"events": True, "policy_snapshots": True})
            == list(_CROSSWALK_EVIDENCE))


def test_an_unknown_requires_value_raises_rather_than_dropping_a_clause() -> None:
    """Silently dropping a clause would be #348.1 wearing the fix's clothes."""
    with pytest.raises(KeyError):
        _cited_clauses({"events": True})


def test_every_cited_row_declares_evidence_this_document_can_have() -> None:
    """`requires` is the gate, so an unknown value would silently drop a clause —
    or raise at render time on the one route that must not fail."""
    allowed = {"events", "policy_snapshots"}
    bad = sorted((c["id"], str(c.get("requires"))) for c in _CROSSWALK_EVIDENCE
                 if c.get("requires") not in allowed)
    assert not bad, f"unknown `requires` value: {bad}"
