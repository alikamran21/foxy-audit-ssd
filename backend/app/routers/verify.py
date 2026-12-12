"""GET /v1/verify — recompute the caller's entire chain and report tampering.

This is the core tamper-evidence demo: if any historical row was altered, its
recomputed chain hash no longer matches the stored one, and every row after it
breaks too (avalanche effect). Returns the first broken sequence number.

L54 · above `VERIFY_LIMIT` rows the request recomputes from the newest trusted
checkpoint the proof job left (`app.checkpoints`), when no more than
`VERIFY_LIMIT` rows follow it, and says which range it covered
(`verified_from_seq`, `verified_to_seq`, `checkpoint`; present only then). With
no such checkpoint the answer is the skip it always was, byte for byte, unless
the proof job's newest `chain` result failed at a seq: then that break (rework
1, R3). Only this route asks for the checkpoint path (`from_checkpoint=True`);
every other caller of `verify_chain` keeps the skip (rework 1, R2).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select, func
from sqlalchemy.orm import Session

from .. import checkpoints, verdicts
from ..anchor import latest_anchor, recompute_head
from ..auth import resolve_org
from ..chain import GENESIS_HASH, hash_for_row
from ..db import get_db
from ..models import AuditLog, Organization, ProofCheck
from ..proof import shown_time
from ..schemas import LastAnchor, VerifyCheckpoint, VerifyResponse
from .logs import limiter          # the app's single Limiter instance

router = APIRouter()

#: #427 · both routes recompute hashes on request, so neither may be looped
#: unthrottled. Per route and per key (the API key the route's auth verified,
#: else the client address; never a header as sent, cutover-security S5):
#: `foxy doctor` calls /v1/verify once per run, the desktop
#: polls it every 15 s, and the dashboard calls it once per sign-in.
VERIFY_RATE = "30/minute"

#: The most rows one request recomputes (#427): from genesis at or under it; above it, from a trusted checkpoint
#: (L54) when no more than this many rows follow one. `desktop/verify_data.PARTIAL_WINDOW_AT` mirrors it.
VERIFY_LIMIT = 50_000


class VerifyOutcome(tuple):
    """`verify_chain`'s answer: the three-tuple `(ok, first_broken_seq, detail)` every caller unpacks (the restore
    drill and the cutover scripts on the VM among them), carrying, for an answer from a checkpoint, the checkpoint
    and the range: `from_seq` (the checkpoint's seq, whose stored hash was matched) to `to_seq` (the last row
    recomputed clean). All three are None for an answer from genesis and for the skip."""
    checkpoint = None
    from_seq = None
    to_seq = None

    def __new__(cls, ok, at, detail, *, checkpoint=None, from_seq=None, to_seq=None):
        self = super().__new__(cls, (ok, at, detail))
        self.checkpoint, self.from_seq, self.to_seq = checkpoint, from_seq, to_seq
        return self


def _skipped():
    """The skip, in the words its readers match (#547; `foxy-dashboard/test_desktop_parity.py` reads this line)."""
    return None, None, "chain too long for full verify"


def verify_chain(db: Session, org_id, *, full: bool = False, from_checkpoint: bool = False,
                 now=None) -> VerifyOutcome:
    """Recompute the content-blind ledger once and return its evidence state.

    ``None`` means verification was intentionally skipped for a chain larger than
    the bounded request-time limit. Callers must not present that state as clean.
    This helper is shared by the normal verifier, the capture-coverage report, the
    staff per-tenant verify, and the restore drill and cutover scripts on the VM.
    ``full=True`` recomputes from genesis at any size (the restore drill).
    ``from_checkpoint=True`` (only ``GET /v1/verify``, rework 1, R2) answers above
    the limit from the newest trusted checkpoint, or with the break the proof job
    found; every other caller keeps the skip.
    """
    total = db.execute(
        select(func.count()).select_from(AuditLog).where(AuditLog.org_id == org_id)
    ).scalar_one()
    if not full and total > VERIFY_LIMIT:
        if not from_checkpoint:
            return VerifyOutcome(*_skipped())
        return _from_checkpoint(db, org_id, now)
    w = checkpoints.walk(db, org_id)
    return VerifyOutcome(w.ok, w.at, w.detail)


def _from_checkpoint(db: Session, org_id, now) -> VerifyOutcome:
    """L54 · the rows after the newest trusted checkpoint, when no more than `VERIFY_LIMIT` follow it; else the
    break the proof job found, or the skip. A stored hash at the checkpoint's seq that is no longer the checkpoint's
    is a break at or before that seq."""
    head = db.execute(select(func.max(AuditLog.seq)).where(AuditLog.org_id == org_id)).scalar() or 0
    cp = checkpoints.trusted_checkpoint(db, org_id, now=now)
    if cp is None or head - cp.seq > VERIFY_LIMIT:
        return _break_the_job_found(db, org_id) or VerifyOutcome(*_skipped())
    if checkpoints.stored_hash(db, org_id, cp.seq) != cp.chain_hash:
        return VerifyOutcome(
            False, cp.seq, f"the stored hash at seq {cp.seq} differs from the checkpoint the proof job made there: "
            f"a change at or before seq {cp.seq}", checkpoint=cp, from_seq=cp.seq, to_seq=cp.seq)
    w = checkpoints.walk(db, org_id, after_seq=cp.seq, prev_hash=cp.chain_hash, upto_seq=head)
    return VerifyOutcome(w.ok, w.at, w.detail, checkpoint=cp, from_seq=cp.seq, to_seq=w.last_seq)


def _break_the_job_found(db: Session, org_id) -> VerifyOutcome | None:
    """L54 rework 1, R3 · the workspace's newest decisive `chain` result, when it failed at a seq: that break, saying
    the proof job found it and when. A failed recompute from genesis retires every checkpoint, so without this the
    next answer was the neutral skip and hid the break. L55 (#671, 1) · decisive means `pass` or `fail`: a newer run
    that raised (recorded `not_run`) decides nothing and must not hide the break again. None when the newest decisive
    result is a pass, or there is none."""
    row = db.execute(select(ProofCheck).where(ProofCheck.org_id == org_id, ProofCheck.check_name == "chain",
                                              ProofCheck.result.in_(("pass", "fail")))
                     .order_by(ProofCheck.ran_at.desc()).limit(1)).scalars().first()
    evidence = row.evidence if row is not None and isinstance(row.evidence, dict) else {}
    seq = evidence.get("first_broken_seq")
    if row is None or row.result != "fail" or not isinstance(seq, int):
        return None
    how = "recompute from genesis" if evidence.get("method") == "genesis" else "recompute from its checkpoint"
    found = evidence.get("detail") or f"a break at seq {seq}"
    return VerifyOutcome(False, seq, f"{found} (found by the proof job's {how} at {shown_time(row.ran_at)})")


def _last_anchor_in_range(db, org_id, result: VerifyOutcome) -> LastAnchor | None:
    """L54 · the LastAnchor block for an answer from a checkpoint: the cross-check answers only when the anchor's
    seq is inside the range this request verified clean (its stored hash is then the recomputed one), else None."""
    a = latest_anchor(db, org_id)
    if a is None:
        return None
    matches = None
    if result[0] is True and result.from_seq <= a.last_seq <= result.to_seq:
        matches = checkpoints.stored_hash(db, org_id, a.last_seq) == a.root_hash
    return LastAnchor(
        chain=a.chain, status=a.status, root_hash=a.root_hash, last_seq=a.last_seq,
        tx_hash=a.tx_hash, block_number=a.block_number,
        anchored_at=a.anchored_at.isoformat() if a.anchored_at else None,
        matches_current_chain=matches,
    )


def _last_anchor(db, org_id, cross_check: bool) -> LastAnchor | None:
    """Build the LastAnchor block. When cross_check is set, recompute the chain
    up to the anchored seq and compare to the anchored root; skipped for very
    long chains (same guard as full verify) so /v1/verify never does an
    unbounded recompute on every call — matches_current_chain stays None then."""
    a = latest_anchor(db, org_id)
    if a is None:
        return None
    matches = None
    if cross_check:
        try:
            matches = (recompute_head(db, org_id, a.last_seq) == a.root_hash)
        except Exception:  # pragma: no cover — never let the cross-check break verify
            matches = None
    return LastAnchor(
        chain=a.chain, status=a.status, root_hash=a.root_hash, last_seq=a.last_seq,
        tx_hash=a.tx_hash, block_number=a.block_number,
        anchored_at=a.anchored_at.isoformat() if a.anchored_at else None,
        matches_current_chain=matches,
    )


# L54 · `response_model_exclude_unset`: the checkpoint fields appear only when set, so every other answer is the
# bytes it always was (its readers key on its shape: the vault's "what breaks what").
@router.get("/v1/verify", response_model=VerifyResponse, response_model_exclude_unset=True)
@limiter.limit(VERIFY_RATE)
def verify(
    request: Request,
    org: Organization = Depends(resolve_org),
    db: Session = Depends(get_db),
):
    total = db.execute(
        select(func.count()).select_from(AuditLog).where(AuditLog.org_id == org.id)
    ).scalar_one()

    # The line `foxy-dashboard/test_l21_brand_lines.py` pins ("A broken link in the chain"), kept whole; `result` is
    # the same answer, for the checkpoint and the range a checkpoint answer carries.
    result = ok, first_broken_seq, detail = verify_chain(db, org.id, from_checkpoint=True)
    cp = getattr(result, "checkpoint", None)
    if cp is None:
        anchor = _last_anchor(db, org.id, cross_check=(total <= VERIFY_LIMIT))
    else:
        anchor = _last_anchor_in_range(db, org.id, result)
    if ok is None:
        return VerifyResponse(
            ok=False,
            count=total,
            first_broken_seq=None,
            detail=detail,              # #547 · the skip's own words: no route takes a "partial window"
            last_anchor=anchor,
        )

    extra = {}
    if cp is not None:
        extra = {"verified_from_seq": result.from_seq, "verified_to_seq": result.to_seq,
                 "checkpoint": VerifyCheckpoint(
                     seq=cp.seq, chain_hash=cp.chain_hash,
                     made_at=cp.made_at.isoformat() if cp.made_at else None,
                     recomputed_from_genesis_at=cp.genesis_at.isoformat() if cp.genesis_at else None)}
    return VerifyResponse(ok=True if ok else False, count=total,
                          first_broken_seq=first_broken_seq, detail=detail,
                          last_anchor=anchor, **extra)


@router.get("/v1/verify/hash/{chain_hash}")
@limiter.limit(VERIFY_RATE)
def verify_hash(
    request: Request,
    chain_hash: str,
    org: Organization = Depends(resolve_org),
    db: Session = Depends(get_db),
):
    """Look up a SINGLE ledger entry by its chain hash and report whether it belongs
    to the caller's org, its verdict, and whether that row still recomputes intact.
    Backs the dashboard "paste any hash to check status" card with real data (there
    is no per-hash lookup elsewhere; /v1/verify recomputes the whole chain)."""
    h = (chain_hash or "").strip().lower()
    row = db.execute(
        select(AuditLog).where(AuditLog.org_id == org.id, AuditLog.chain_hash == h)
    ).scalar_one_or_none()
    if row is None:
        return {"found": False, "chain_hash": h}

    # Recompute THIS row's hash (needs the predecessor's stored hash) so we can report
    # verified vs tampered without recomputing the entire chain.
    prev_hash = GENESIS_HASH
    if row.seq > 1:
        prev_hash = db.execute(
            select(AuditLog.chain_hash)
            .where(AuditLog.org_id == org.id, AuditLog.seq == row.seq - 1)
        ).scalar_one_or_none() or GENESIS_HASH
    expected = hash_for_row(row, prev_hash)
    verified = (expected == row.chain_hash)

    verdict = row.gemini_verdict or {}
    graded = row.grading_status == "graded"
    # #545 · the decision as the Passport counts it (`app.verdicts`): an undetermined or escalated row is not a pass.
    # #605 · the owner's order (2026-10-24), the ledger's: what Foxy did to the data first (a prompt the host blocked
    # or redacted, graded or not), then breach, unknown, review, safe. L28 · #613 · D2 (a): read from the verdict
    # whatever the grading status, as both ledgers' badges read it (`verdictOf`, `verdict_of`, `logs._CATEGORY`).
    if not verified:
        status = "tampered"
    elif row.event_type in ("blocked", "response_blocked"):
        status = "blocked"
    elif row.event_type == "redacted":
        status = "redacted"
    elif verdict.get("policy_breach"):
        status = "breach"
    elif verdicts.is_unknown(verdict):
        status = "unknown"
    elif verdicts.is_escalated(verdict):
        status = "human_review"
    elif graded:
        status = "safe"
    elif row.grading_status == "failed":
        status = "flag"
    else:
        status = "pending"

    return {
        "found": True,
        "seq": row.seq,
        "chain_hash": row.chain_hash,
        "policy_tag": row.policy_tag,
        "agent": row.agent,
        "verified": verified,
        "status": status,
        "created_at": row.created_at.isoformat() if row.created_at else None,
    }
