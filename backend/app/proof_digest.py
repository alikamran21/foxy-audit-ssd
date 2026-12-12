"""L63 · Live proof's day digest (foxy-extras `plans/features-2027/f5-live-proof.md`, section 10.4, 1 and 2, and
Amendment 13).

Each workspace's Live proof is sealed one UTC day at a time in `proof_digests`. A day's four lists, each in order of
time, then name, then hash (`_key`), sorted here and never by SQL (a timestamp's microseconds and the database's
collation would order them differently):

  results   the workspace's results of the day (`proof_checks.ran_at` in the day): each `evidence_hash`
  platform  the platform's results of the day (`platform_proof_checks`): each `evidence_hash`
  receipts  the workspace's deletion receipts of the day (`deletion_receipts.day`): each `receipt_hash`, the SHA-256
            of the canonical JSON of its kind, day, removed, period, cutoff and time, times to the second
  staff     the staff actions on the workspace the Proof page lists (`staff_access.LISTED`, `created_at` in the day):
            each `staff_leaf`, the SHA-256 of its seq, action, time and staff-chain hash (Amendment 13, 1), so what
            the pack shows is bound to the staff chain's entry; who and their role are shown, never sealed

A list's root is the SHA-256 of its canonical JSON; the digest is the SHA-256 of the canonical JSON of the format, the
workspace, the day, the previous day's digest (null on the first day), the four roots and the four counts. The
canonical form is `proof.canonical_json`; the verifier holds its own copy to it (`tests/test_l63_hermetic.py`).

A day closes at 01:00 UTC the next day, when no usage pass or staff action begun before midnight is still open; the
proof pass that begins after that seals it (`make_digests`, at the start of every pass, so check 16 in the same pass
reads it). Every live workspace gets a digest for each closed day it lacks, in order, from the day of its first
result, a day with nothing included, so the chain has no holes. A list past its retention (its day's start older than
its period: results, platform and receipts 400 days, staff 365, by period alone) is checked by its stored root, never
recomputed from what is left of it.

`publish_due` runs in the anchor thread after the staff chain: for each live workspace whose newest digest is not yet
published (a newest digest never tried first, then the longest since its last try, then the longest-unpublished), at
most `PUBLISH_PER_SWEEP` a sweep and none started `PUBLISH_BUDGET_SECONDS` after the sweep's first, the digests after
its newest confirmed publication are recomputed from the rows and linked to it (every day, at the first), and only
then is the newest one sent through the ledger anchor's provider (`anchor.run_provider`: the same contract, wallet
and confirmation). It seals every earlier one through `prev`. A mismatch refuses; a failure is kept on the row
(redacted, the error's type first), retried at the next sweep, and alerted once per set of failing workspaces
(`alert_publish_failures`). The stub provider and anchoring off publish nothing. Nothing here reads or writes
`chain_anchors`.
"""

from __future__ import annotations

import hashlib
import logging
import time
import uuid
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from . import proof
from .models import Organization, ProofCheck, ProofDigest

log = logging.getLogger("foxy.proof_digest")

FORMAT = "foxy.proof_digest.v1"
LISTS = ("results", "platform", "receipts", "staff")
#: Each list's retention in days, from its day's start (Amendment 13, 1): Live proof's results and the receipts are
#: kept 400 days (`usage.PROOF_CHECKS_KEEP_DAYS`), staff actions 365 (privacy §9; `admin_actions_retention_days`),
#: by period alone, even where a row survives longer. The verifier holds the same numbers.
RETENTION_DAYS = {"results": 400, "platform": 400, "receipts": 400, "staff": 365}
#: A day closes this long after its end.
CLOSE_AFTER = timedelta(hours=1)
#: MAIN's additions (Amendments 13 and 15): at most this many publications a sweep, and none started once
#: `PUBLISH_BUDGET_SECONDS` have passed since the sweep's first (`time.monotonic`); the rest wait for the next sweep, in
#: the same order. Each can wait 180 s for its receipt in the ledger anchor's thread, so a slow chain holds the ledger's
#: next sweep and its alerts back by at most the budget plus one receipt's wait.
PUBLISH_PER_SWEEP = 20
PUBLISH_BUDGET_SECONDS = 300
#: platform_config marker holding the set of failing publications last alerted on.
PUBLISH_MARKER = "ops.proof_digest_publish"
_UTC = timezone.utc


def _sha(obj) -> str:
    return hashlib.sha256(proof.canonical_json(obj).encode("utf-8")).hexdigest()


def _day(value) -> str:
    return value.isoformat() if isinstance(value, date) else str(value)


def day_start(d: date) -> datetime:
    return datetime(d.year, d.month, d.day, tzinfo=_UTC)


def last_closed_day(now: datetime) -> date:
    """The newest UTC day closed at `now` (it closes at 01:00 UTC the next day)."""
    return (now.astimezone(_UTC) - timedelta(days=1) - CLOSE_AFTER).date()


def past_retention(name: str, d: date, now: datetime) -> bool:
    """Whether list `name` of day `d` is past its retention at `now`: its day's start is older than its period."""
    return day_start(d) < now.astimezone(_UTC) - timedelta(days=RETENTION_DAYS[name])


def receipt_fields(*, kind: str, day, removed, period_days, cutoff, purged_at) -> dict:
    """A receipt as the pack shows it and its hash covers: the account export's own keys, times to the second."""
    return {"kind": kind, "day": _day(day), "removed": int(removed),
            "period_days": None if period_days is None else int(period_days),
            "cutoff": proof.shown_time(cutoff), "purged_at": proof.shown_time(purged_at)}


def receipt_hash(fields: dict) -> str:
    return _sha(fields)


def staff_leaf(*, seq, action: str, at, staff_chain_hash) -> str:
    """Amendment 13, 1: a staff item's seq, action and time bound to its staff-chain hash. A row with no staff-chain
    entry (older than migration 0066) carries null for both."""
    when = at if isinstance(at, str) else proof.shown_time(at)
    return _sha({"seq": None if seq is None else int(seq), "action": action, "at": when,
                 "staff_chain_hash": staff_chain_hash})


def list_root(leaves) -> str:
    return _sha(list(leaves))


def digest_of(*, workspace, day, prev, roots: dict, counts: dict) -> str:
    return _sha({"format": FORMAT, "workspace": str(workspace), "day": _day(day), "prev": prev,
                 "roots": {k: roots[k] for k in LISTS}, "counts": {k: int(counts[k]) for k in LISTS}})


def _key(when: str, name: str, leaf: str) -> tuple:
    return (when, name, leaf)


# ── the lists ─────────────────────────────────────────────────────────────────────────────────────────────────────

_RESULT_LEAVES = "SELECT ran_at, check_name, evidence_hash FROM {table} WHERE {who} ran_at >= :lo AND ran_at < :hi"
_RECEIPTS = ("SELECT kind, day, removed, period_days, cutoff, purged_at FROM deletion_receipts "
             "WHERE org_id = :o AND day >= :first AND day <= :last")
_STAFF = ("SELECT seq, action, created_at, chain_hash, staff_user_id FROM admin_actions "
          "WHERE target_org_id = :o AND action = ANY(:listed) AND created_at >= :lo AND created_at < :hi")


def _empty() -> dict:
    return {k: [] for k in LISTS}


def day_leaves(db: Session, org_id, first: date, last: date) -> dict:
    """{day: {list: [leaf, ...]}} for the closed days `first` to `last`, each list in its canonical order."""
    from .staff_access import LISTED
    lo, hi = day_start(first), day_start(last) + timedelta(days=1)
    keyed: dict = {}

    def put(d, name, key):
        keyed.setdefault(d, _empty())[name].append(key)

    for name, table, who in (("results", "proof_checks", "org_id = :o AND"), ("platform", "platform_proof_checks", "")):
        params = {"lo": lo, "hi": hi} | ({"o": org_id} if who else {})
        for ran_at, check, h in db.execute(text(_RESULT_LEAVES.format(table=table, who=who)), params):
            when = proof.shown_time(ran_at)
            put(date.fromisoformat(when[:10]), name, _key(when, check, h))
    for kind, d, removed, period_days, cutoff, purged_at in db.execute(
            text(_RECEIPTS), {"o": org_id, "first": first, "last": last}):
        f = receipt_fields(kind=kind, day=d, removed=removed, period_days=period_days, cutoff=cutoff,
                           purged_at=purged_at)
        put(d, "receipts", _key(f["purged_at"], kind, receipt_hash(f)))
    for seq, action, created_at, chain_hash, _staff in db.execute(
            text(_STAFF), {"o": org_id, "listed": list(LISTED), "lo": lo, "hi": hi}):
        when = proof.shown_time(created_at)
        put(date.fromisoformat(when[:10]), "staff",
            _key(when, action, staff_leaf(seq=seq, action=action, at=when, staff_chain_hash=chain_hash)))
    return {d: {k: [leaf for _w, _n, leaf in sorted(v)] for k, v in lists.items()} for d, lists in keyed.items()}


def _roots_counts(lists: dict) -> tuple[dict, dict]:
    return {k: list_root(lists[k]) for k in LISTS}, {k: len(lists[k]) for k in LISTS}


def stored_roots(row: ProofDigest) -> tuple[dict, dict]:
    return ({k: getattr(row, f"{k}_root") for k in LISTS}, {k: getattr(row, f"{k}_count") for k in LISTS})


# ── making the digests (at the start of each proof pass) ──────────────────────────────────────────────────────────

def _make_for(db: Session, org_id, now: datetime) -> int:
    """Seal every closed day `org_id` lacks, in order, from the day after its newest digest (or its first result's
    day). Stages the rows; the caller commits."""
    newest = db.execute(select(ProofDigest.day, ProofDigest.digest).where(ProofDigest.org_id == org_id)
                        .order_by(ProofDigest.day.desc()).limit(1)).first()
    if newest is not None:
        first, prev = newest.day + timedelta(days=1), newest.digest
    else:
        first_ran = db.execute(select(func.min(ProofCheck.ran_at)).where(ProofCheck.org_id == org_id)).scalar()
        if first_ran is None:
            return 0
        first, prev = proof._second(first_ran).astimezone(_UTC).date(), None
    last = last_closed_day(now)
    if first > last:
        return 0
    leaves = day_leaves(db, org_id, first, last)
    made, d = 0, first
    while d <= last:
        roots, counts = _roots_counts(leaves.get(d, _empty()))
        digest = digest_of(workspace=org_id, day=d, prev=prev, roots=roots, counts=counts)
        db.add(ProofDigest(org_id=org_id, day=d, prev=prev, digest=digest, made_at=now,
                           **{f"{k}_root": roots[k] for k in LISTS}, **{f"{k}_count": counts[k] for k in LISTS}))
        prev, made, d = digest, made + 1, d + timedelta(days=1)
    db.flush()
    return made


def make_digests(db: Session, now: datetime) -> int:
    """Every live workspace's closed days it lacks (`_make_for`), each workspace in its own transaction, so one that
    fails (logged by the error's type only) stops no other. Returns how many were made. As the login role."""
    now = proof._second(now)
    org_ids = db.execute(select(Organization.id).where(Organization.deleted_at.is_(None))
                         .order_by(Organization.id)).scalars().all()
    db.rollback()
    made = 0
    for oid in org_ids:
        try:
            n = _make_for(db, oid, now)
            db.commit()
            made += n
        except Exception as exc:               # noqa: BLE001 (one workspace must not stop the others)
            db.rollback()
            log.warning("day digests for %s were not made (%s)", oid, type(exc).__name__)
    return made


# ── checking a run of stored digests against the rows ─────────────────────────────────────────────────────────────

def first_mismatch(db: Session, org_id, first: date, last: date, prev: str | None, now: datetime) -> str | None:
    """The first day from `first` to `last` whose stored digest does not hold, or None when every one does: the days
    are whole, each `prev` links to the day before (`prev` for `first`), each digest recomputes from its roots and
    counts, and each list within its retention recomputes from the rows."""
    rows = db.execute(select(ProofDigest).where(ProofDigest.org_id == org_id, ProofDigest.day >= first,
                                                ProofDigest.day <= last).order_by(ProofDigest.day)).scalars().all()
    leaves = day_leaves(db, org_id, first, last)
    expected = first
    for row in rows:
        if row.day != expected or row.prev != prev:
            return expected.isoformat()
        roots, counts = stored_roots(row)
        if digest_of(workspace=org_id, day=row.day, prev=row.prev, roots=roots, counts=counts) != row.digest:
            return row.day.isoformat()
        got = leaves.get(row.day, _empty())
        for name in LISTS:
            if past_retention(name, row.day, now):
                continue
            if list_root(got[name]) != roots[name] or len(got[name]) != counts[name]:
                return row.day.isoformat()
        prev, expected = row.digest, row.day + timedelta(days=1)
    return None if expected == last + timedelta(days=1) else expected.isoformat()


# ── publishing the newest digest (in the anchor thread) ───────────────────────────────────────────────────────────

_DUE_SQL = text("""
    WITH n AS (SELECT DISTINCT ON (d.org_id) d.org_id, d.day, d.published_status, d.published_attempted_at
                 FROM proof_digests d JOIN organizations o ON o.id = d.org_id AND o.deleted_at IS NULL
                ORDER BY d.org_id, d.day DESC),
         c AS (SELECT org_id, max(day) AS day FROM proof_digests WHERE published_status = 'confirmed' GROUP BY org_id),
         f AS (SELECT org_id, min(day) AS day FROM proof_digests GROUP BY org_id)
    SELECT n.org_id, n.day, c.day AS confirmed_day, f.day AS first_day
      FROM n JOIN f ON f.org_id = n.org_id LEFT JOIN c ON c.org_id = n.org_id
     WHERE n.published_status IS DISTINCT FROM 'confirmed'
     ORDER BY n.published_attempted_at NULLS FIRST, coalesce(c.day + 1, f.day), n.org_id
     LIMIT :k
""")


def _since(now: datetime, began: float) -> datetime:
    """The sweep's `now` plus the `time.monotonic` time since `began`, to the second."""
    return proof._second(now + timedelta(seconds=time.monotonic() - began))


def _publish_one(db: Session, org_id, newest_day: date, confirmed_day: date | None, first_day: date, settings,
                 now: datetime, began: float) -> bool:
    """Check the digests after the newest confirmed publication against the rows, then send the newest one. The
    chain check judges retention at the sweep's `now`; the row's times are its own (rework 2, Amendment 16, 3): the
    attempt when it starts and the confirmation when the receipt comes back, each `_since` the sweep's first
    publication began (`began`)."""
    from . import anchor
    attempted = _since(now, began)
    if confirmed_day is not None:
        start = confirmed_day + timedelta(days=1)
        prev = db.execute(select(ProofDigest.digest).where(ProofDigest.org_id == org_id,
                                                           ProofDigest.day == confirmed_day)).scalar()
    else:
        start, prev = first_day, None
    bad = first_mismatch(db, org_id, start, newest_day, prev, now)
    row = db.get(ProofDigest, (org_id, newest_day))
    chain = settings.anchor_evm_chain if settings.anchor_provider == "evm" else settings.anchor_provider
    if bad is not None:
        receipt = anchor.AnchorReceipt(chain=chain, status="failed", detail=f"digest chain check failed: day {bad}")
        log.warning("day digest for %s refused: day %s does not hold", org_id, bad)
    else:
        try:
            receipt = anchor.run_provider(row.digest, settings)
        except Exception as exc:                # noqa: BLE001 (record the failure, as anchor_org does)
            safe = anchor._redact(str(exc), settings)
            log.warning("day digest for %s not published (%s)", org_id, type(exc).__name__)
            receipt = anchor.AnchorReceipt(chain=chain, status="failed", detail=f"{type(exc).__name__}: {safe}"[:500])
    confirmed = receipt.status == "confirmed"
    row.published_status = "confirmed" if confirmed else "failed"
    row.published_chain = receipt.chain
    row.published_contract = settings.anchor_evm_contract if settings.anchor_provider == "evm" else None
    row.published_tx = receipt.tx_hash
    row.published_block = receipt.block_number
    row.published_attempted_at = attempted
    row.published_confirmed_at = _since(now, began) if confirmed else None
    row.published_detail = None if confirmed else (receipt.detail or "not confirmed")[:500]
    db.commit()
    return confirmed


def publish_due(db: Session, settings, now: datetime | None = None) -> int:
    """Publish the newest digest of each live workspace that needs it: one never tried first, then the longest since
    its last try (a refused chain cannot hold every place), then the longest-unpublished. At most `PUBLISH_PER_SWEEP` a
    sweep, and none started `PUBLISH_BUDGET_SECONDS` after the first; each row's attempt and confirmation carry their
    own times. Returns how many were confirmed. Nothing with anchoring off or the stub provider."""
    if not settings.anchor_enabled or settings.anchor_provider == "stub":
        return 0
    now = proof._second(now or datetime.now(_UTC))
    due = db.execute(_DUE_SQL, {"k": PUBLISH_PER_SWEEP}).all()
    db.rollback()
    confirmed, began = 0, None
    for i, (org_id, newest_day, confirmed_day, first_day) in enumerate(due):
        if began is None:
            began = time.monotonic()
        elif time.monotonic() - began >= PUBLISH_BUDGET_SECONDS:
            log.info("day digest publication: %s left for the next sweep (the %s s budget)", len(due) - i,
                     PUBLISH_BUDGET_SECONDS)
            break
        try:
            confirmed += _publish_one(db, org_id, newest_day, confirmed_day, first_day, settings, now, began)
        except Exception as exc:                # noqa: BLE001 (one workspace must not stop the sweep)
            db.rollback()
            log.warning("day digest publication skipped %s (%s)", org_id, type(exc).__name__)
    return confirmed


def alert_publish_failures(db: Session, settings) -> bool:
    """Staff are told once per set of live workspaces whose newest digest's publication failed
    (`notify.alert_operators_once`, marker `PUBLISH_MARKER`, keyed on the count and a hash of the sorted ids); with
    none, the marker clears, so the next failure alerts again. The words name the count, never a workspace."""
    from .notify import alert_operators_once
    from .platform_config import get_marker, set_marker
    failing = sorted(str(oid) for oid, status in db.execute(text("""
        SELECT DISTINCT ON (d.org_id) d.org_id, d.published_status
          FROM proof_digests d JOIN organizations o ON o.id = d.org_id AND o.deleted_at IS NULL
         ORDER BY d.org_id, d.day DESC""")) if status == "failed")
    db.rollback()
    if not failing:
        if get_marker(db, PUBLISH_MARKER):
            set_marker(db, PUBLISH_MARKER, "")
            db.commit()
        return False
    key = f"{len(failing)}:{hashlib.sha256(','.join(failing).encode()).hexdigest()[:16]}"
    where = f"{len(failing)} workspace(s)"
    body = (f"The newest Live proof day digest of {where} was not published to the public chain. Each digest's "
            f"publication and its error are in proof_digests; the anchor thread tries again every sweep. This is sent "
            f"once for this set of failures, and again if the set changes.")
    return alert_operators_once(
        db, settings.alert_email, marker=PUBLISH_MARKER, key=key, title="Live proof: day digests not published",
        body=body, preheader=f"Day digests not published for {where}.",
        subject="[Foxy Audit] Live proof: day digests not published", target_type="proof.digest_publish",
        announce=lambda: log.warning("live proof: day digests not published for %s", where))


__all__ = ["FORMAT", "LISTS", "RETENTION_DAYS", "PUBLISH_PER_SWEEP", "PUBLISH_BUDGET_SECONDS", "PUBLISH_MARKER",
           "day_start", "last_closed_day", "past_retention", "receipt_fields", "receipt_hash", "staff_leaf",
           "list_root", "digest_of", "day_leaves", "stored_roots", "make_digests", "first_mismatch", "publish_due",
           "alert_publish_failures"]
