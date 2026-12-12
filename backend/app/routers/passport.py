"""POST /v1/passport — generate a cryptographically verifiable compliance report.

Queries the last 30 days (or a custom range) of audit logs for the calling org,
recomputes the chain to verify integrity, aggregates stats by policy tag, and
renders the ``compliance_passport.html`` Jinja2 template.

Returns **PDF** (``application/pdf``), rendered from that template by weasyprint.
The production image installs pango/cairo/gdk-pixbuf for exactly this.

There is no HTML fallback. This is an evidence artefact, so a caller that asked
for a PDF and cannot be given one gets a 500 rather than a substitute document
under a success status — a hard failure gets retried, a silent substitute gets
filed. The weasyprint import stays inside the handler so a host without it can
still boot the app and serve every other route.
"""

from __future__ import annotations

import logging
import base64
import os
from collections import defaultdict
from datetime import datetime, timedelta, timezone

import hashlib
import re

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from jinja2 import Environment, FileSystemLoader
from markupsafe import Markup
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..anchor import latest_anchor, latest_confirmed_anchor
from ..auth import resolve_org
from ..chain import GENESIS_HASH, hash_for_row
from ..config import get_settings
from ..db import get_db
from ..evidence_coverage import calculate_capture_coverage
from ..models import AuditLog, Organization
from ..policy_snapshot import policy_snapshot_hash
from .. import policy_engine, verdicts
from .badge import _explorer_tx
from .logs import limiter          # the app's single Limiter instance

log = logging.getLogger("foxy.passport")
router = APIRouter()


# ── C3 · THE CROSSWALK CLAUSES THIS DOCUMENT EVIDENCES ───────────────────────
#
# The Passport grouped its evidence by `policy_tag` and by nothing else, so it
# named the customer's own labels and never the obligations the evidence bears
# on. This table is the grouping an auditor actually reads: one row per CLAUSE.
#
# ⚠ IT LIVES IN CODE RATHER THAN BEING READ FROM docs/compliance/crosswalk.yaml,
# AND THAT IS NOT LAZINESS. The backend image's build context is `backend/`
# (backend/Dockerfile: `COPY . .`), so `docs/` is not in the container at all —
# a renderer that read the YAML would work in the test suite and raise in
# production, on the one route that must not hand back a substitute document.
# The reconciliation happens where the file DOES exist instead:
# tests/integration/test_passport_crosswalk.py asserts every id below is a real
# crosswalk row whose clause, status and requirement wording still match the
# YAML. A clause corrected there and not here fails that test. (`regime` is the
# only field not compared verbatim: the crosswalk keys them `PDPL_KSA` and
# `EU_AI_ACT`, and a document a human reads prints "Saudi PDPL" and "EU AI
# Act" — the clause identifies the row.)
#
# ⚠ ONLY ROWS WHOSE CONTROL OR EVIDENCE NAMES SOMETHING PRESENT IN THIS
# DOCUMENT. Rows for the account/log export endpoints, for deletion, for the
# published privacy notice — real rows, all of them — are NOT cited here,
# because this document is not that evidence. `status` is copied from the
# crosswalk and never upgraded: every one of them reads `partial`, and a
# Passport is not what closes the gap each row's own notes describe.
#
# ⚠ AND `requires` NAMES THE EVIDENCE THE ROW IS CITED AGAINST, so a period that
# did not produce it does not cite the clause. The first cut of this table had no
# such gate and rendered all thirteen rows on a period whose own §06 said
# "NOT ASSESSED — no report-period events": thirteen obligations declared
# evidenced by nothing. Evidence that does not exist bears on nothing (#348.1).
#   "events"           — needs at least one event in the period
#   "policy_snapshots" — needs §05 to have recorded one
_CROSSWALK_EVIDENCE: tuple[dict[str, str], ...] = (
    # ── The per-org hash chain, recomputed over this reporting period ────────
    {"id": "HIPAA-001", "regime": "HIPAA", "clause": "164.308(a)(1)(ii)(D)",
     "requirement": "Information system activity review",
     "status": "partial", "requires": "events",
     "evidenced_by": "The period's events, recomputed and sealed (§01 and §06)."},
    {"id": "HIPAA-010", "regime": "HIPAA", "clause": "164.312(b)",
     "requirement": "Audit controls",
     "status": "partial", "requires": "events",
     "evidenced_by": "Every recorded event carries its own chained commitment (§06)."},
    {"id": "HIPAA-011", "regime": "HIPAA", "clause": "164.312(c)(1)",
     "requirement": "Integrity",
     "status": "partial", "requires": "events",
     "evidenced_by": "The chain recomputation result and the root hash on the cover."},
    {"id": "PCI-003", "regime": "PCI DSS", "clause": "Req. 10.2.1",
     "requirement": "Audit logs are enabled and active for all system components",
     "status": "partial", "requires": "events",
     "evidenced_by": "The event count and sequence range for the period (§01 and §06)."},
    {"id": "PCI-004", "regime": "PCI DSS", "clause": "Req. 10.3.2",
     "requirement": "Audit log files are protected to prevent modifications by individuals",
     "status": "partial", "requires": "events",
     "evidenced_by": "The chain check in §06, and the public anchor where one exists."},
    {"id": "ISO-008", "regime": "ISO 27001", "clause": "A.5.33",
     "requirement": "Protection of records",
     "status": "partial", "requires": "events",
     "evidenced_by": "The chain check in §06: falsification of an earlier record is detectable."},
    {"id": "ISO-010", "regime": "ISO 27001", "clause": "A.8.15",
     "requirement": "Logging",
     "status": "partial", "requires": "events",
     "evidenced_by": "The event ledger this document reports over (§01, §04 and §06)."},
    {"id": "EUAI-002", "regime": "EU AI Act", "clause": "Art. 26(6)",
     "requirement": ("Deployers of high-risk AI systems shall keep the logs "
                     "automatically generated by that high-risk AI system"),
     "status": "partial", "requires": "events",
     "evidenced_by": "The retained per-event record the sequence range in §06 covers."},
    # ── What this document does NOT contain ──────────────────────────────────
    {"id": "SOC2-003", "regime": "SOC 2", "clause": "CC6.7",
     "requirement": ("The entity restricts the transmission, movement, and "
                     "removal of information"),
     "status": "partial", "requires": "events",
     "evidenced_by": "No prompt or response text appears anywhere in this document: "
                     "only hashes, counts and policy metadata."},
    {"id": "GDPR-002", "regime": "GDPR", "clause": "Art. 25",
     "requirement": "Data protection by design and by default",
     "status": "partial", "requires": "policy_snapshots",
     "evidenced_by": "The policy configuration in force for these events, bound into "
                     "the chain payload (§05)."},
    # ── Evidence a third party can check without us ──────────────────────────
    {"id": "ISO-006", "regime": "ISO 27001", "clause": "A.5.28",
     "requirement": "Collection of evidence",
     "status": "partial", "requires": "events",
     "evidenced_by": "The export-and-verify route in the final section, and the "
                     "root hash it must reproduce."},
    {"id": "KSA-005", "regime": "Saudi PDPL", "clause": "Art. 4",
     "requirement": "The right of access to their personal data",
     "status": "partial", "requires": "events",
     "evidenced_by": "This document itself, which the workspace produces on request."},
    {"id": "LGPD-005", "regime": "LGPD", "clause": "Art. 18",
     "requirement": "Access to the data",
     "status": "partial", "requires": "events",
     "evidenced_by": "This document itself, which the workspace produces on request."},
)


def _cited_clauses(evidence: dict[str, bool]) -> list[dict[str, str]]:
    """The rows above whose `requires` evidence this period actually produced.

    Its own function rather than a comprehension inside the route, because the
    `policy_snapshots` gate cannot be reached through the ingest API — the server
    records a policy snapshot on every event it accepts — while it IS reachable in
    a real ledger, whose pre-V3 rows carry none (see §05's own empty state). A
    branch that production reaches and no request can is exactly the branch worth
    lifting somewhere a test can call it directly.

    Raises KeyError on an unknown `requires` value, deliberately: silently
    dropping a clause would be the #348.1 defect wearing the fix's clothes, and
    the value is a module constant, so a KeyError here is a programming error
    caught by tests rather than anything a request can provoke.
    """
    return [row for row in _CROSSWALK_EVIDENCE if evidence[row["requires"]]]

# templates/ lives at  backend/app/templates/, NOT backend/app/routers/templates/
# os.path.dirname(__file__) == .../backend/app/routers — so we go one level up.
_TEMPLATE_DIR = os.path.join(os.path.dirname(__file__), "..", "templates")
_jinja_env = Environment(
    loader=FileSystemLoader(_TEMPLATE_DIR),
    autoescape=True,
)

# ── the images the cover carries (#25) ───────────────────────────────────────
#
# Four PNGs under templates/seals/: the three verification seals (§12.3 — gold
# for a verified chain, red line art for a broken one, amber for no events;
# 320 px transparent, the owner's originals byte for byte) and the brand mark
# (§12.1, the shipped logo, 120 px — three times the 40 px box .brand-mark
# gives it, 288 dpi on paper; the 256 px source was oversampled even for
# print). They used to be three ~30 KB base64 literals inside the template
# beside a 44 KB one, and Jinja picked one seal per render while parsing all
# three; now the one to embed is chosen HERE and inlined as a `data:` URI.
#
# Read ONCE at import and never fetched: the renderer stays offline and
# self-contained by construction — no `base_url`, no file scheme, nothing for
# `_passport_url_fetcher` to refuse — and a missing file is an import error on
# the box that lacks it rather than a passport with a hole where the seal was.
_SEAL_DIR = os.path.join(_TEMPLATE_DIR, "seals")


def _data_uri(filename: str) -> str:
    with open(os.path.join(_SEAL_DIR, filename), "rb") as fh:
        return "data:image/png;base64," + base64.b64encode(fh.read()).decode("ascii")


#: keyed by the `chain_verification` word the template branches on; every
#: value that is not "verified" or "failed" (today: "not_checked") is the
#: no-events seal, exactly as the template's `{% else %}` chose it.
_SEAL_URIS = {
    "verified": _data_uri("seal-verified.png"),
    "failed": _data_uri("seal-failed.png"),
    "noevents": _data_uri("seal-noevents.png"),
}
_BRAND_MARK_URI = _data_uri("brand-mark.png")


def _seal_uri(chain_verification: str) -> str:
    """The one seal this document embeds: gold only on a verified chain."""
    return _SEAL_URIS.get(chain_verification, _SEAL_URIS["noevents"])


# ── Two guards on what the renderer is allowed to be told to do ──────────────
#
# Both exist because ONE value in this template lands in CSS rather than in
# markup: the running footer is `content:"{{ org_name_css }} · …"` inside the
# `@page` block, and `org.name` is chosen by the customer at `POST /v1/signup`
# (`SignupRequest.name` is an unvalidated `str | None`, kept verbatim apart from
# `.strip()[:255]`).
#
# Jinja's autoescape is INERT there. `<style>` is a raw-text element, so the
# `&#34;` it emits for a quote is five literal characters to a CSS parser and
# not a string delimiter — but a RAW NEWLINE ends a CSS string as a
# `<bad-string>`, and everything after it is parsed as CSS. Measured against
# this very template with tinycss2, which is weasyprint's own parser:
#
#   an org name of "Acme", a NEWLINE, then
#   "; content:url(http://169.254.169.254/latest/meta-data/) ;"
#     -> a VALID `content: url(…)` declaration in the @bottom-left margin box.
#        make_margin_boxes -> build.content_to_boxes -> get_image_from_uri ->
#        default_url_fetcher -> urlopen. Server-side SSRF, customer-chosen URL.
#   an org name of "Acme", a NEWLINE, then
#   "}}  .seal,.seal-facts,.seal-state{display:none}  @page{@bottom-left{"
#     -> a valid TOP-LEVEL rule with the rest of the stylesheet intact, which
#        removes the CHAIN BROKEN seal from the document handed to an auditor.
#
# The second is the worse of the two and needs no network at all, so neither
# guard is sufficient alone. `_css_string` closes the injection; the fetcher is
# the boundary that still holds if a future edit reopens one.


_CSS_UNSAFE = re.compile(r"""[\\"'<\x00-\x1f\x7f]""")


def _css_string(value: str) -> str:
    """Escape ``value`` for use inside a CSS string literal in a ``<style>`` block.

    Escapes exactly what can end the string or the element: the backslash, both
    quotes, ``<`` (so ``</style`` cannot close the raw-text element), and every
    control character — a raw newline being the one that makes a `<bad-string>`.
    Everything else, ``&`` and ``{`` and ``}`` included, is inert INSIDE a string
    literal and is left alone; that is also why the footer stops printing
    ``&amp;`` for an org named "A&B".

    The trailing space on each escape is load-bearing: CSS consumes up to six hex
    digits and then one following whitespace, so without it ``A" B`` would come
    back as ``A"B``.

    Returns `Markup` so Jinja does NOT escape it again — HTML-escaping a CSS
    escape is what produced the ``&amp;`` above.
    """
    return Markup(_CSS_UNSAFE.sub(lambda m: "\\%06x " % ord(m.group()), value))


def _passport_url_fetcher(url: str):
    """Refuse every fetch. The passport is a self-contained document.

    Every asset it carries is an inline ``data:`` URI — the cover mark and the
    one verification seal `_seal_uri` chose, both read from templates/seals/ at
    import — precisely so that nothing is fetched at render time; the template
    says as much beside the seal. So any OTHER URL reaching
    the renderer is one the document does not need and did not have when it was
    written. Refuse it rather than let the server issue the request.

    This is also why PYSEC-2026-2034 (weasyprint < 68: `urllib` follows a
    redirect without re-running a custom ``url_fetcher``, so an allowlist can be
    bypassed on the second hop) does not apply to this fetcher: there is no
    second hop to bypass on. A `data:` URI is resolved in-process and every other
    scheme never reaches `urlopen` at all.

    weasyprint wraps whatever this raises in `URLFetchingError` and treats a
    failed image as a warning, so a refusal degrades one asset rather than
    failing the document.
    """
    if url[:5].lower() != "data:":
        raise ValueError(
            "the compliance passport renders offline; it fetches nothing")
    # data: is resolved by urllib in-process, no socket. Delegated rather than
    # decoded here so weasyprint keeps owning the shape of the result dict.
    from weasyprint.urls import default_url_fetcher
    return default_url_fetcher(url)


def _issued_to(request: Request, org: Organization, db: Session) -> str:
    """Who asked for this document — an auditor's first question about a report.

    Session-authenticated means a named person clicked Generate; a Bearer key
    means a machine produced it. Both are true answers and neither is guessed.

    🔴 #418 · A3 · THE PERSON `resolve_org` VALIDATED, NEVER THE COOKIE. This read
    `request.session["user_id"]` itself, so a Bearer request carrying a revoked
    admin cookie was "issued to" that admin. `resolve_org` records the user only on
    its validated cookie path; a Bearer request is the key, whatever rides along."""
    user = getattr(request.state, "session_user", None)
    if user is None:
        return "API key (SDK)"
    return user.email if user.org_id == org.id else "Dashboard session"


def _utc(value: datetime) -> datetime:
    """A stored instant as UTC, whatever zone the session handed it back in.
    A naive value is one the column type already guarantees was UTC."""
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def _document_id(org_id: str, date_from: str, date_to: str, root_hash: str, proof_digest: str | None = None) -> str:
    """A quotable reference for this document, derived from what it reports.

    Deliberately excludes the generation timestamp: the same period over the same
    chain is the same document and gets the same id, so two copies can be compared
    by reference rather than by eye. Derived, never random: §12.6.

    L55 (f5-live-proof.md, Amendment 3, D6) · the period's Live proof results are reported too, and new passes inside
    an open period change them, so their digest (`_platform_proof`) joins the material, but only when the period
    holds a result: a period without one keeps the id it always had. Rework 1 (R3) · the id also changes when the
    400-day purge removes results from an old period: the document then says something different, so it is another
    document."""
    material = f"{org_id}|{date_from}|{date_to}|{root_hash}"
    if proof_digest:
        material += f"|proof:{proof_digest}"
    return "FA-" + hashlib.sha256(material.encode("utf-8")).hexdigest()[:12].upper()


def _daily_checks() -> tuple:
    """L63 · the checks recorded once a day: their row says so, where the section says Live proof checks every hour
    (Amendment 13). Not in the rows themselves, so the section's digest is unchanged by it."""
    from ..proof import DAILY_CHECKS
    return DAILY_CHECKS


def _platform_proof(db: Session, org_id, start: datetime, end: datetime) -> dict:
    """L55 · "Platform proof for the period": Live proof's results recorded in [start, end), per check in
    `proof.CHECKS` order: its plain words, whether it is the platform's, how many runs, passed, failed and neither (not
    run or not set up), and the period's newest result with its time and `evidence_hash`. `digest` is the SHA-256 of
    the rows' canonical form when any result is in the period, else None, so it changes when the 400-day purge removes
    an old period's results (`_document_id`). Read in the request's scoped transaction, so only this workspace's rows
    and the platform's. Rework 1 (R3) · the counts and the newest row come from SQL, a row per check: never every
    result, never the `evidence` column (a one-year Passport read about 79,000 rows with their evidence to count
    them). Rework 2 (R12) · `ran_at` is to the second, so of two results in one second the higher `id` is the newest:
    the planner never picks it."""
    from ..models import PlatformProofCheck, ProofCheck
    from ..proof import CHECKS, PLAIN, PLATFORM_CHECKS, RESULT_WORDS, canonical_json, shown_time
    counts: dict[str, tuple[int, int, int]] = {}
    newest: dict[str, tuple] = {}
    workspace = tuple(c for c in CHECKS if c not in PLATFORM_CHECKS)
    for model, where in ((ProofCheck, (ProofCheck.org_id == org_id, ProofCheck.check_name.in_(workspace))),
                         (PlatformProofCheck, (PlatformProofCheck.check_name.in_(PLATFORM_CHECKS),))):
        where = (*where, model.ran_at >= start, model.ran_at < end)
        for check, runs, passed, failed in db.execute(
                select(model.check_name, func.count(), func.count().filter(model.result == "pass"),
                       func.count().filter(model.result == "fail")).where(*where).group_by(model.check_name)):
            counts[check] = (runs, passed, failed)
        for check, result, ran_at, evidence_hash in db.execute(
                select(model.check_name, model.result, model.ran_at, model.evidence_hash).where(*where)
                .distinct(model.check_name).order_by(model.check_name, model.ran_at.desc(), model.id.desc())):
            newest[check] = (result, ran_at, evidence_hash)
    rows = []
    for check in CHECKS:
        runs, passed, failed = counts.get(check, (0, 0, 0))
        result, ran_at, evidence_hash = newest.get(check, (None, None, None))
        rows.append({
            "check": check, "plain": PLAIN[check], "platform": check in PLATFORM_CHECKS, "runs": runs,
            "passed": passed, "failed": failed, "other": runs - passed - failed,
            "newest_result": result,
            "newest_word": RESULT_WORDS.get(result, result) if result else "No result in this period",
            "newest_at": shown_time(ran_at) if result else None,
            "newest_hash": evidence_hash if result else None})
    any_result = any(r["runs"] for r in rows)
    digest = hashlib.sha256(canonical_json(rows).encode("utf-8")).hexdigest() if any_result else None
    return {"any": any_result, "rows": rows, "digest": digest}


def _renderer():
    """weasyprint's HTML class, imported at call time so the app boots without weasyprint (and a test can stand a
    recording subclass on the module).

    L46 · #644 · importing weasyprint sets Pillow's process-wide LOAD_TRUNCATED_IMAGES (weasyprint/images.py), and the
    first render in a process is that import: it could land between `upload_avatar`'s reset of the flag and its
    `load()`, so one upload could store a cut-off image. The flag goes back right after the import. The Passport draws
    only its own images, so the process keeps Pillow strict (`upload_avatar` still sets it too)."""
    from weasyprint import HTML
    from PIL import ImageFile
    ImageFile.LOAD_TRUNCATED_IMAGES = False
    return HTML


@router.post("/v1/passport")
# #427 · recomputes a window of the chain and renders a PDF per call; the same
# rate as the log export (`logs.py`, GET /v1/logs/export).
@limiter.limit("6/minute")
def generate_passport(
    request: Request,
    org: Organization = Depends(resolve_org),
    db: Session = Depends(get_db),
    days: int = Query(default=30, ge=1, le=365),
    date_from: str | None = Query(default=None, description="ISO date YYYY-MM-DD; overrides `days`"),
    date_to: str | None = Query(default=None, description="ISO date YYYY-MM-DD; defaults to now"),
):
    now = datetime.now(timezone.utc)

    def _parse(d: str | None):
        if not d:
            return None
        try:
            return datetime.fromisoformat(d).replace(tzinfo=timezone.utc)
        except ValueError:
            return None

    # An explicit from/to range (dashboard date pickers) overrides the rolling
    # `days` window. window_end is exclusive-of-next-day so the whole 'to' day counts.
    start = _parse(date_from)
    end_day = _parse(date_to)
    window_end = (end_day + timedelta(days=1)) if end_day else now
    if start is None:
        start = now - timedelta(days=days)

    rows = db.execute(
        select(AuditLog)
        .where(AuditLog.org_id == org.id,
               AuditLog.created_at >= start,
               AuditLog.created_at < window_end)
        .order_by(AuditLog.seq.asc())
    ).scalars().all()

    # ── Verify the chain ─────────────────────────────────────────────────
    chain_verified: bool | None = True if rows else None
    broken_seq = None
    chain_detail = "Report-period chain hashes verified."
    prev_hash = GENESIS_HASH

    # If the window doesn't start at seq 1, fetch the hash of the row before.
    if rows and rows[0].seq > 1:
        predecessor = db.execute(
            select(AuditLog.chain_hash)
            .where(AuditLog.org_id == org.id, AuditLog.seq == rows[0].seq - 1)
        ).scalar_one_or_none()
        if predecessor:
            prev_hash = predecessor

    for row in rows:
        expected = hash_for_row(row, prev_hash)
        if expected != row.chain_hash:
            chain_verified = False
            broken_seq = row.seq
            chain_detail = f"Report-period chain hash mismatch at seq {row.seq}."
            break
        prev_hash = row.chain_hash
    if not rows:
        chain_detail = "No audit events were captured in the selected report period."

    # ── Aggregate stats ──────────────────────────────────────────────────
    policy_stats: dict[str, dict] = defaultdict(
        lambda: {"count": 0, "breaches": 0, "total_tokens": 0}
    )
    policy_snapshots: dict[str, dict] = {}
    breach_events = 0
    # ── Host-side enforcement tallies (blocked/redacted events + honest states) ──
    blocked_events = 0
    redacted_events = 0
    # A response the SDK withheld from the calling application. Counted apart
    # from blocked_events because that line reads "Prompts Blocked" and a
    # response block did NOT stop the prompt reaching a provider. The SDK only
    # sends this type when nothing reached the caller — a stream cut after some
    # chunks were yielded arrives as an ordinary `stream` row and is never
    # counted here, because attesting prevention that did not happen is the one
    # thing this document must not do.
    response_blocked_events = 0
    unknown_evaluator_events = 0
    # Q2a · an agentic judge CALLED `flag_for_human_review` on these. Counted on
    # its own because it is neither of the two things this document already
    # tallies: not a breach (no finding was made) and not "could not determine"
    # (the model determined, deliberately, that a person should look). Folding it
    # into either would misdescribe it to an auditor in opposite directions.
    human_review_events = 0
    # #347 · rows NOTHING HAS GRADED YET, or whose grading gave up. `rows` is not
    # filtered by `grading_status` — deliberately, the chain segment this document
    # seals has to be every row in the period — so before this counter existed an
    # ungraded row carried an empty verdict, matched none of the three exclusions
    # above, and fell through into "Compliant". A Passport pulled seconds after
    # ingestion read 100% beside "Graded by an AI model: 0". Pending, in_progress
    # and failed are one line: for this figure the distinction that matters is
    # only that no verdict exists to justify a pass.
    ungraded_events = 0
    # #317 · rows that are NOT a compliant pass, counted once each. It is not the
    # sum of the tallies above, because more than one of them can describe the
    # same row — see the comment on `compliant_events`.
    non_compliant_events = 0
    # ── #228 · WHO GRADED THESE EVENTS ────────────────────────────────────────
    # This document is what a customer hands an auditor, and until now it stated
    # a compliance rate without ever saying what produced the verdicts behind it.
    # On a deployment with no reachable provider key the worker grades every
    # ordinary row with the deterministic rules engine, and the resulting
    # "Evaluator Could Not Determine: 0" reads as "the AI judge determined all the
    # rest" — the sharpest form of #228, because it is the one sentence a third
    # party relies on. Counted from the RECORD (`gemini_verdict.graded_by`), never
    # from whether this deployment happens to hold a provider key: the key is a
    # deployment setting and grading is per-tenant, so the setting cannot answer
    # the question for any particular event.
    ai_graded_events = 0
    rules_graded_events = 0
    # Graded before graded_by existed, so the ledger simply does not record who
    # graded them. NOT folded into either count above and never inferred: an
    # honest "not recorded" is the only true thing to say about these rows.
    grader_unrecorded_events = 0
    # #326 · of the rules-graded rows, those fail-closed flagged for a human:
    # no AI judge was reachable and the deployment chose to say so on the row.
    # Counted from the row's own `fail_closed`, never from this deployment's
    # switch — the setting says what would happen, the row says what did.
    fail_closed_events = 0
    # ...and how many of those are held at human review (the rules said clean or
    # human_review); the rest were breaches by the rules and are counted above.
    fail_closed_review_events = 0
    enforced_rule_counts: dict[str, int] = defaultdict(int)
    for row in rows:
        tag = row.policy_tag
        policy_stats[tag]["count"] += 1
        policy_stats[tag]["total_tokens"] += row.token_count
        verdict = row.gemini_verdict or {}
        # L33 · #619 · D2 · the breach the Breach badge names (`verdicts.is_breach`): a prompt the host blocked or
        # redacted is prevented egress, never a breach, as section 02 of the document says. It read `policy_breach`
        # alone, so such a row with a breach verdict was printed under "Breaches" and left out of "Compliant".
        is_breach = verdicts.is_breach(verdict, row.event_type)

        if is_breach:
            policy_stats[tag]["breaches"] += 1
            breach_events += 1
        metadata = row.event_metadata or {}
        # Host-side enforcement: blocked/redacted are prevented egress, counted
        # separately from model breaches; the rule ids that fired are aggregated.
        if row.event_type == "blocked":
            blocked_events += 1
        elif row.event_type == "redacted":
            redacted_events += 1
        elif row.event_type == "response_blocked":
            response_blocked_events += 1
        if row.event_type in policy_engine.ENFORCEMENT_EVENT_TYPES:
            for rule in (metadata.get("policy_rules") or []):
                # Coverage ids say what the scan could not read. Aggregating
                # them here would list "we could not read the response" beside
                # phi.ssn_pattern under "Policy rule enforced / Times fired",
                # which reads as a control that fired.
                if policy_engine.is_coverage_rule(rule):
                    continue
                enforced_rule_counts[str(rule)] += 1
        # Evaluator-unknown is an honest "could not determine", never a pass. #545 · the rule lives in
        # `app.verdicts`, which the verify-a-hash card reads too.
        is_unknown = verdicts.is_unknown(verdict)
        # `elif` preserved deliberately: a row already counted as an unknown is
        # not also counted as an escalation, exactly as before this phase.
        is_escalated = verdicts.is_escalated(verdict)
        if is_unknown:
            unknown_evaluator_events += 1
        elif is_escalated:
            human_review_events += 1
        # #347 · anything the worker has not finished with. Not folded into the
        # unknown tally: "the evaluator could not determine" is an answer, and
        # this is the absence of one.
        is_ungraded = row.grading_status != "graded"
        if is_ungraded:
            ungraded_events += 1
        # #317 · the exclusion is decided HERE, per row, and never by subtracting
        # the tallies from each other — see `compliant_events` below.
        if is_breach or is_unknown or is_escalated or is_ungraded:
            non_compliant_events += 1
        # Authorship, over the rows that actually carry a verdict. A pending or
        # failed row is not "unrecorded" — it is not graded yet, and grading
        # already has its own tallies elsewhere in this document.
        if row.grading_status == "graded":
            graded_by = verdict.get("graded_by")
            if graded_by == "ai":
                ai_graded_events += 1
            elif graded_by == "rules":
                rules_graded_events += 1
                if verdict.get("fail_closed") is True:
                    fail_closed_events += 1
                    if verdict.get("decision") == "human_review":
                        fail_closed_review_events += 1
            elif graded_by is None:
                grader_unrecorded_events += 1
        snapshot = metadata.get("policy_snapshot")
        snapshot_hash = metadata.get("policy_snapshot_hash")
        if (isinstance(snapshot, dict) and isinstance(snapshot_hash, str)
                and policy_snapshot_hash(snapshot) == snapshot_hash):
            item = policy_snapshots.setdefault(snapshot_hash, {
                "hash": snapshot_hash, "events": 0, "snapshot": snapshot,
            })
            item["events"] += 1

    policies = []
    for tag, s in sorted(policy_stats.items()):
        policies.append({
            "tag": tag,
            "count": s["count"],
            "breaches": s["breaches"],
            "avg_tokens": round(s["total_tokens"] / s["count"]) if s["count"] else 0,
        })
    policy_snapshot_rows = sorted(
        policy_snapshots.values(), key=lambda item: item["hash"]
    )

    total_events = len(rows)
    # ── #317 · WHAT "COMPLIANT" MEANS, AND WHY IT IS NOT A SUBTRACTION OF THREE
    #    TALLIES ─────────────────────────────────────────────────────────────
    #
    # The line that stood here read `total - breach_events - human_review_events`,
    # and the comment above it stated the resulting contradiction in full: the
    # fine print said BOTH that escalated events are "not counted as compliant"
    # (true — the term was there) and that events the evaluator could not
    # determine are "never counted as a compliant pass" (FALSE — nothing
    # subtracted them, so every `unknown` row was printed to an auditor inside
    # the Compliant figure and inside the rate). That comment ended "DO NOT
    # 'tidy' this line without reading that entry first", because the fix moves a
    # headline number on a document that has already been issued.
    #
    # ⚠ THAT INSTRUCTION WAS FOLLOWED, NOT IGNORED. The entry is open issue
    # #317; the owner's decision (2026-09-06) is to subtract `unknown` AND to
    # surface it beside the rate rather than below it, which §01 now does.
    #
    # ⚠ AND #317's CLASS HAD A FOURTH MEMBER THE FIRST FIX MISSED: a row nothing
    # has graded (#347). It carries no verdict, so it matched none of the three
    # exclusions and was printed as a compliant pass — the same defect, one
    # column over. Excluded on the owner's decision of 2026-09-09, on the same
    # reasoning as `unknown`.
    #
    # ⚠ BLAST RADIUS, ACCEPTED AND STATED SO IT IS NOT A MYSTERY: a Passport
    # re-issued over a period that already had one reports a LOWER compliance
    # rate than the copy issued before this change — no data changed, no event
    # was re-graded, only the definition moved. §01's fine print spells the
    # formula out so anyone holding both copies can reconcile them. #347 is a
    # SECOND such drop, accepted on the same grounds; a re-issue may also move
    # UPWARDS as the worker finishes rows that were pending when the first copy
    # was generated, which is the one direction of movement that needs no
    # explaining and is the reason the ungraded line is printed rather than
    # merely subtracted.
    #
    # ⚠ AND IT IS COUNTED PER ROW, NOT SUBTRACTED PER TALLY, BECAUSE THE THREE
    # TALLIES OVERLAP. `breach_events` reads `policy_breach` and
    # `unknown_evaluator_events` reads `decision`, and one row can satisfy both:
    # `judge.validate` passes any verdict whose decision is already `unknown`
    # through untouched, and `worker._grade_one` substitutes the rules engine
    # only when the reason begins `evaluator_unavailable`. So a judge that flags
    # a concern AND reports it could not settle the question is stored, and lands
    # in both tallies. `total - breaches - unknowns - escalations` would exclude
    # that row twice and, over a period of such rows, print a NEGATIVE
    # "Compliant" to an auditor. Pinned by
    # test_a_row_that_is_both_a_breach_and_an_unknown_is_excluded_once.
    #
    # ⚠ NOT via `judge_fail_closed` either, and not since #326 gave the switch
    # meaning (2026-09-21): a flagged row is decision=human_review with
    # policy_breach as the rules said, or a rules breach kept as a breach —
    # never the breach+unknown pair. The providers' `_fallback` still returns
    # that pair under the switch, and the worker still discards it wholesale.
    compliant_events = total_events - non_compliant_events
    compliance_rate = round(
        (compliant_events / total_events * 100) if total_events else 100, 1
    )

    # Host-side enforcement summary — prompts prevented from leaving the host,
    # recorded as tamper-evident evidence, alongside the policies that fired.
    enforced_events = blocked_events + redacted_events + response_blocked_events
    allowed_events = total_events - enforced_events
    policies_enforced = [
        {"rule": rule, "count": count}
        for rule, count in sorted(enforced_rule_counts.items())
    ]

    coverage = calculate_capture_coverage(
        db,
        org.id,
        start=start,
        end=window_end,
        limit=25,
        chain_verified=chain_verified,
        chain_detail=chain_detail,
    )

    # ── Public-chain anchor (Phase 3 A1) — cite it if the org has one ────
    #
    # #397 · THE WITNESS, NOT THE NEWEST RECEIPT. Section 07 describes the most
    # recent CONFIRMED anchor, because that is the only kind a third party can
    # check; a newer failed or pending attempt is named beside it rather than
    # replacing it. And the section says what the witness COVERS: production's
    # last confirmed anchor is dated 2026-08-23, and a document that printed it
    # under a September period as "this root was published to a public chain"
    # implied a currency it did not have. `covers_period` is true only when the
    # anchored head sequence reaches the last record of this period.
    witness = latest_confirmed_anchor(db, org.id)
    attempt = latest_anchor(db, org.id)
    anchor = witness or attempt
    anchor_ctx = None
    if anchor is not None:
        period_last_seq = rows[-1].seq if rows else 0
        anchor_ctx = {
            "chain": anchor.chain,
            "status": anchor.status,
            "tx_hash": anchor.tx_hash,
            "block_number": anchor.block_number,
            "root_hash": anchor.root_hash,
            "last_seq": anchor.last_seq,
            # #372 · a timestamptz comes back in the DB SESSION's zone, so
            # formatting it with a literal "UTC" printed Karachi wall-clock
            # beside a genuinely-UTC generated_at. Convert first.
            "anchored_at": _utc(anchor.anchored_at).strftime("%Y-%m-%d %H:%M:%S UTC")
            if anchor.anchored_at else None,
            "covers_period": anchor.status == "confirmed" and anchor.last_seq >= period_last_seq,
            "uncovered": sum(1 for r in rows if r.seq > anchor.last_seq),
            "period_last_seq": period_last_seq,
            "latest_attempt": None if attempt is None or attempt.id == anchor.id else {
                "status": attempt.status,
                "anchored_at": _utc(attempt.anchored_at).strftime("%Y-%m-%d %H:%M:%S UTC")
                if attempt.anchored_at else None,
            },
        }

    # ── Independent-verification routes (§12.4) ──────────────────────────
    # Only URLs that genuinely exist and genuinely work for a third party. The
    # public status page is the org's own badge token — omitted entirely when the
    # workspace has not published one, rather than printing a link that 404s.
    settings = get_settings()
    # #2 · the verify page's origin is the dashboard's origin, and that is a
    # structural fact rather than a lucky one: `/dashboard` (main.py) and
    # `/verify/{token}` (badge.py) are routes of the SAME ASGI app, customer_api,
    # and both reverse proxies (deploy/nginx-foxyaudit.conf, deploy/Caddyfile)
    # pass the app host through whole, splitting nothing but `/admin`. So the
    # only origin a customer can reach the dashboard on is one that serves the
    # verify route too. test_passport_render pins both ends — the two routes
    # share an app, and the path this prints answers 200.
    site_root = (settings.dashboard_url or "").rsplit("/dashboard", 1)[0]
    verify_url = (f"{site_root}/verify/{org.public_badge_token}"
                  if getattr(org, "public_badge_token", None) and site_root else None)
    # An anchored root is the ONE hash in this document a third party can check
    # without any cooperation from us or the customer.
    explorer_url = (_explorer_tx(anchor.chain, anchor.tx_hash)
                    if anchor is not None and anchor.status == "confirmed" else None)

    # #348.1 · cite only the clauses THIS period actually produced evidence for.
    crosswalk_evidence = _cited_clauses({
        "events": bool(total_events),
        "policy_snapshots": bool(policy_snapshot_rows),
    })

    root = rows[-1].chain_hash if rows else GENESIS_HASH
    platform_proof = _platform_proof(db, org.id, start, window_end)
    generated_at = datetime.now(timezone.utc)
    chain_verification = ("verified" if chain_verified is True
                          else "failed" if chain_verified is False
                          else "not_checked")

    # ── Render ───────────────────────────────────────────────────────────
    template = _jinja_env.get_template("compliance_passport.html")
    html_string = template.render(
        brand_mark_src=_BRAND_MARK_URI,
        seal_src=_seal_uri(chain_verification),
        document_id=_document_id(str(org.id), start.strftime("%Y-%m-%d"),
                                 (end_day or now).strftime("%Y-%m-%d"), root, platform_proof["digest"]),
        platform_proof=platform_proof,
        daily_checks=_daily_checks(),
        generated_by=_issued_to(request, org, db),
        verify_url=verify_url,
        explorer_url=explorer_url,
        org_name=org.name,
        # CSS context, not markup — see _css_string. Kept separate from
        # org_name so the body still gets the plain autoescaped value.
        org_name_css=_css_string(org.name or ""),
        org_id=str(org.id),
        plan_tier=getattr(org, "plan_tier", None),
        date_from=start.strftime("%Y-%m-%d"),
        date_to=(end_day or now).strftime("%Y-%m-%d"),
        generated_at=generated_at.strftime("%Y-%m-%d %H:%M:%S UTC"),
        total_events=total_events,
        compliant_events=compliant_events,
        breach_events=breach_events,
        compliance_rate=compliance_rate,
        allowed_events=allowed_events,
        blocked_events=blocked_events,
        redacted_events=redacted_events,
        response_blocked_events=response_blocked_events,
        enforced_events=enforced_events,
        unknown_evaluator_events=unknown_evaluator_events,
        human_review_events=human_review_events,
        ungraded_events=ungraded_events,
        ai_graded_events=ai_graded_events,
        rules_graded_events=rules_graded_events,
        grader_unrecorded_events=grader_unrecorded_events,
        fail_closed_events=fail_closed_events,
        fail_closed_review_events=fail_closed_review_events,
        policies_enforced=policies_enforced,
        policies=policies,
        policy_snapshots=policy_snapshot_rows,
        chain_verification=chain_verification,
        chain_detail=chain_detail,
        broken_seq=broken_seq,
        first_seq=rows[0].seq if rows else "None",
        last_seq=rows[-1].seq if rows else "None",
        root_hash=root,
        genesis_hash=GENESIS_HASH,
        anchor=anchor_ctx,
        coverage=coverage,
        crosswalk_evidence=crosswalk_evidence,
        crosswalk_omitted=len(_CROSSWALK_EVIDENCE) - len(crosswalk_evidence),
    )
    
    # A PDF or an honest error — never HTML wearing a 200.
    #
    # This used to fall back to HTMLResponse on any failure, so a caller asking
    # for a PDF could be handed a different document type under a success status
    # and have no way to tell. For an evidence artefact that is the worst of the
    # three outcomes: a hard failure gets retried or escalated, a substitute gets
    # filed. The image installs pango/cairo/gdk-pixbuf precisely so this path
    # stays dead (verified: the container renders application/pdf), which is also
    # why making it loud costs nothing in practice.
    #
    # 500, not 502 or 503. 502 would claim an upstream service failed — weasyprint
    # is in-process. 503 would imply "try again shortly", but the realistic cause
    # is a missing native library, which no amount of retrying fixes. A renderer
    # that cannot render is this server failing at its own job.
    #
    # The import stays INSIDE the handler (`_renderer`) so the app still boots
    # without weasyprint installed.
    try:
        HTML = _renderer()
        pdf_bytes = HTML(string=html_string,
                         url_fetcher=_passport_url_fetcher).write_pdf()
    except Exception as exc:
        # Type name only, never str(exc). This is an authenticated request, and a
        # weasyprint/native-lib failure carries library paths and system detail in
        # its message. The type is enough to tell "no PDF renderer installed"
        # apart from "the template blew up", which is all this line is for.
        log.error("passport PDF render failed: %s", type(exc).__name__)
        raise HTTPException(
            status_code=500,
            detail="could not render the passport PDF",
        ) from None
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": "attachment; filename=passport.pdf"},
    )
