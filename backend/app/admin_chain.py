"""The staff audit trail's hash chain — one implementation, writer and verifier.

``admin_actions`` is the record of what Foxy's own staff did: who suspended a
tenant, who replayed a webhook, who revealed an org id. Until now it was an
ordinary table. Every row after this ships carries ``seq``, ``prev_hash`` and
``chain_hash``, so:

    Hn = SHA256( canonical_json(row_n) || H_{n-1} )

and a recompute from the first chained row forward re-derives every hash. An
edited field, a deleted row in the middle, a re-ordered pair — each breaks the
recompute at a nameable ``seq``.

WHAT THIS PROVES, AND WHAT IT DOES NOT
--------------------------------------
It is a chain over a table in a database Foxy controls. Anyone who can edit a
row can also recompute every hash after it, so this is NOT proof against Foxy —
it is proof against a careless edit, a partial restore, and an intruder who
changes data without knowing the scheme. Two further limits, both real:

  * REMOVING ENTRIES FROM THE END leaves nothing behind. seq 1..N-k recomputes
    perfectly; only an outside witness who recorded the older head would notice.
  * ROWS WRITTEN BEFORE THIS SHIPPED have no hash and cannot be given one that
    means anything. They stay exactly as they are — real audit rows that predate
    the mechanism. See ``verify_admin_chain``'s ``unchained`` count.

ANCHORING (A1) — THE FIRST LIMIT NOW HAS AN ANSWER
--------------------------------------------------
``anchor.py`` publishes this chain's head to a public chain and records the
receipt in ``admin_chain_anchors``, exactly as it already did for the customer
ledger. That is the outside witness the first bullet asks for: once a head is
published, seq 1..N-k no longer satisfies a receipt that says last_seq=N, and a
wholesale delete cannot restart at seq 1 unnoticed (#143, #144).
``verify_admin_anchor`` below is the check, and it is deliberately SEPARATE from
``verify_admin_chain``: the internal recompute answers "is this chain
self-consistent", the anchor answers "is it the same chain we published", and
conflating them would let a truncated-but-consistent chain read as clean.

⚠ WHAT THE SURFACES MAY NOW SAY, AND WHAT THEY STILL MAY NOT.
The old rule here was "say 'sequence unbroken', never 'tamper-evident', UNTIL
[anchoring] EXISTS". It exists, so a surface reporting a chain with a CONFIRMED
anchor may now use the project's own phrase — "tamper-evident, independently
verifiable" — which is the same thing said about the customer ledger.

It may NOT say "immutable" or "tamper-proof". anchor.py:16: an anchor makes
tampering "externally detectable after the next anchor, not impossible". The
window between anchors is real, the pre-0066 rows are not covered at all, and
neither word appears anywhere in this codebase about either chain.
Unanchored, or anchored-but-unconfirmed, the old wording still applies:
"sequence unbroken" and nothing more.

CANONICAL FORM
--------------
The same canonical JSON the customer chain uses — ``sort_keys=True``,
``separators=(",",":")``, ``ensure_ascii=True`` — so key order can never move a
hash. Two things are normalised INSIDE this function rather than at the call
site, because a writer and a verifier that normalise differently is the classic
hash-chain bug:

  * ``created_at`` is converted to UTC before ``isoformat()``. Postgres returns
    a ``timestamptz`` in the SESSION timezone, so a database running west of UTC
    hands the verifier "…T05:34:56-07:00" for the instant the writer serialised
    as "…T12:34:56+00:00". Same moment, different string, broken chain — on
    every deployment whose DB timezone is not UTC.
  * UUID-ish fields go through ``str()`` on a parsed ``uuid.UUID``, so a caller
    passing an upper-case string hashes the same bytes the database returns.

RETENTION (#498)
----------------
``usage.purge_admin_actions`` removes rows past the retention window (Privacy §9:
"up to 365 days"). Chained rows go only as a PREFIX, and the purge records the last
one it removed, ``{"seq": K, "chain_hash": H_K}``, in ``platform_config`` under
``ADMIN_CHAIN_PURGED_KEY`` (an ops marker: not in ``CONFIG_SCHEMA``, so no staff
route writes it), in the same transaction and under ``ADMIN_CHAIN_LOCK``. Both walks
then start at K+1 from H_K, and the writer goes on from there if no chained row is
left. A gap the record does not explain still reads as ``missing``.

The record is a row any database writer can write, so the anchors check it
(``_purged_too_young``, the branch's security review): an anchor of entry a was
published before entry a+1 was written, so a record that removes entries after a
confirmed anchor still inside the retention window is not the purge's, and both
checks report a break, as a removed start did before. An anchored entry the purge
removed is ABSENCE (ok None), never a match. What no check here can see: a forged
record that no anchor contradicts (no anchoring, or every anchor older than the
window).

KNOWN BOUNDARY: ``detail`` is a JSONB column, and JSONB stores numbers as
``numeric``. An integer, a bool, a string, null, a list and an ordinary float
all round-trip byte-identically through it. A float large or small enough that
``repr`` uses exponent form (1e16, 1e-7) does NOT — Postgres re-renders it in
positional form and the recompute would differ. No call site puts such a value
in ``detail`` (they carry counts, ids, statuses and short strings), and the
round-trip is guarded for the shapes that are used.
"""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import NamedTuple

from sqlalchemy import func, select, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from .config import get_settings
from .models import AdminAction, AdminChainAnchor, PlatformConfig

ADMIN_CHAIN_GENESIS = "0" * 64
ADMIN_CHAIN_VERSION = 1

# The verify route recomputes on request, so it must stay bounded. Same posture
# as verify.py's ledger limit: over the bound, report "not verified" rather than
# spending an unbounded amount of a request on it. NEVER report it as clean.
ADMIN_CHAIN_VERIFY_LIMIT = 50_000

# Advisory-lock key for the single platform-wide chain. TWO-INT form on purpose:
# Postgres keeps two-key advisory locks in a different space from single-key
# ones, and billing.py / admin_campaigns.py already hold single-key locks keyed
# by hashtext(offer_id). Using the pair makes a collision with those impossible
# by construction rather than by choosing a lucky constant.
ADMIN_CHAIN_LOCK = (0x464F5859, 1)          # 'FOXY', chain #1

# How long a staff action waits for the chain before giving up LOUDLY.
#
# ⚠ THE LOCK IS NOT WHAT MAKES A SLOW CALLER BLOCK EVERYONE — MEASURED.
# A dense, gap-free sequence allocated inside the caller's transaction has to
# serialise across that whole transaction, whatever mechanism does it. With
# writer A holding its transaction open for 6s after recording:
#
#     pg_advisory_xact_lock + FOR UPDATE   B waited 5.70s, succeeded
#     no lock at all, unique catches forks  B waited 5.70s, IntegrityError
#
# Identical. Dropping the lock moves the wait from pg_advisory_xact_lock onto
# the insert into uq_admin_actions_seq, because B cannot see A's uncommitted
# row and picks the same seq. It trades a wait that succeeds for a wait that
# fails. So the lock stays, and the real fix is that no caller may hold its
# transaction open across slow work — enforced at the call sites and guarded by
# test_no_route_does_slow_work_after_recording_an_action.
#
# This timeout is the backstop for the caller nobody guarded. It applies to any
# lock wait, so it bounds the lock-free shape's index wait too.
ADMIN_CHAIN_LOCK_TIMEOUT_MS = 5000

#: #498 · the `platform_config` key holding the last chained row the retention purge removed. See RETENTION above.
ADMIN_CHAIN_PURGED_KEY = "admin_chain.purged_through"


def take_admin_chain_lock(db: Session, read=None) -> tuple:
    """#579 · take ADMIN_CHAIN_LOCK for the rest of this transaction, waiting no longer than
    ADMIN_CHAIN_LOCK_TIMEOUT_MS, then run `read(db)` (when given) under the same bound. `(True, read's result)` when
    held; `(False, None)` when a wait ran out (55P03), and the transaction is then aborted, so the caller rolls back
    or raises. Any other error propagates. The one sequence the writer (`admin_audit.record_admin_action`, which
    reads the tail with `chain_head`) and the retention purge (`usage.purge_admin_actions`) both run.

    The timeout is SET LOCAL, so it is scoped to this transaction, and it is reset as soon as `read` returns: the
    caller's own statements must not inherit a five-second ceiling they never asked for. The writer's `FOR UPDATE`
    read of the tail stays inside the bound, as it was before this helper: every writer of a chained row holds this
    lock first, but a session that locked the tail without it (an operator's open repair) would otherwise hold every
    staff action and staff sign-in for as long as it stayed open (L3 resume, the code review of #579).

    ⚠ INTERPOLATED, NOT BOUND, and a bare integer. SET takes no parameters (Postgres answers `SET LOCAL
    lock_timeout = $1` with a syntax error), and `5000ms` unquoted is a second syntax error, because lock_timeout's
    own default unit is already milliseconds. The value is this module's int constant coerced with %d."""
    db.execute(text("SET LOCAL lock_timeout = %d" % int(ADMIN_CHAIN_LOCK_TIMEOUT_MS)))
    try:
        db.execute(text("SELECT pg_advisory_xact_lock(:cls, :obj)"),
                   {"cls": ADMIN_CHAIN_LOCK[0], "obj": ADMIN_CHAIN_LOCK[1]})
        result = read(db) if read is not None else None
    except OperationalError as exc:
        if getattr(getattr(exc, "orig", None), "sqlstate", None) != "55P03":    # lock_not_available
            raise
        return False, None
    db.execute(text("SET LOCAL lock_timeout = DEFAULT"))
    return True, result


class ChainPoint(NamedTuple):
    """A chained row's place: what the writer reads from the tail, and what the purge records."""
    seq: int
    chain_hash: str


def _purged_value():
    """The purge record as a scalar subquery, so a walk reads it IN THE SAME STATEMENT as its rows: one snapshot,
    and a purge committing mid-walk can never pair an old record with newer rows (a false "missing")."""
    return select(PlatformConfig.value).where(
        PlatformConfig.key == ADMIN_CHAIN_PURGED_KEY).scalar_subquery()


def purged_through(value) -> ChainPoint | None:
    """The record's point, or None for no record (or one that does not parse, which explains no gap)."""
    try:
        return ChainPoint(int(value["seq"]), str(value["chain_hash"]))
    except (TypeError, KeyError, ValueError):
        return None


def _walk_start(first_seq: int, value) -> tuple[ChainPoint | None, int, str] | None:
    """(the record, the first seq to expect, the hash before it) for a walk whose first row is `first_seq`: at 1 from
    genesis with no record, else just past the record. None when the record CONTRADICTS the table (rework 1): the
    purge removes a prefix and records its end in one transaction, so in any snapshot every chained row lies past
    the record, and a row at or below it means something else changed one of them. A deleted tail under a record
    naming its end read as clean before."""
    purged = purged_through(value)
    if purged is None:
        return None, 1, ADMIN_CHAIN_GENESIS
    if first_seq <= purged.seq:
        return None
    return purged, purged.seq + 1, purged.chain_hash


def _contradiction(first_seq: int, purged: ChainPoint) -> str:
    return (f"the retention record says every entry up to {purged.seq} was removed, but entry {first_seq} is "
            "still there")


def _ends(db: Session) -> tuple[int | None, int | None, ChainPoint | None]:
    """(the first chained seq, the last, the purge record), read in ONE statement: one snapshot."""
    first, last, value = db.execute(
        select(func.min(AdminAction.seq), func.max(AdminAction.seq), _purged_value())
        .where(AdminAction.seq.isnot(None))
    ).one()
    return first, last, purged_through(value)


#: How long an anchor's receipt may be written after the head it read: the provider call between the two. A staff
#: action in that call is written before the receipt, so the check below gives it this much room.
_ANCHOR_RECEIPT_SLACK = timedelta(days=1)


def _purged_too_young(db: Session, purged: ChainPoint | None) -> int | None:
    """#498 · the first entry the purge's record says was removed although an anchor dates it inside the retention
    window, or None. A confirmed anchor of entry a, published at A, was read before entry a+1 was written, so a+1 is
    younger than A (less the receipt slack); the purge removes only what is older than the window. So no anchor with
    a < K may be younger than the window. A database writer can forge the record, not the public chain the anchor
    is checkable against.

    ⚠ The window is TODAY's setting. Raising ADMIN_ACTIONS_RETENTION_DAYS after a purge makes this read that purge
    as a break (and refuse new anchors) until the anchors it saw age past the new window; lowering it is safe. The
    record cannot carry its own window: a forged one would carry whatever disarms this check."""
    if purged is None:
        return None
    since = (datetime.now(timezone.utc) - timedelta(days=get_settings().admin_actions_retention_days)
             + _ANCHOR_RECEIPT_SLACK)
    a = db.execute(select(func.min(AdminChainAnchor.last_seq)).where(
        AdminChainAnchor.status == "confirmed", AdminChainAnchor.last_seq < purged.seq,
        AdminChainAnchor.anchored_at > since)).scalar()
    return None if a is None else a + 1


def _as_uuid_str(value) -> str | None:
    """``None`` stays ``None``; anything else becomes the canonical lower-case
    UUID text Postgres will hand back to the verifier."""
    if value is None:
        return None
    return str(value if isinstance(value, uuid.UUID) else uuid.UUID(str(value)))


def _as_utc_iso(value: datetime) -> str:
    """UTC, always — see the module docstring. A naive datetime is treated as
    UTC, which is what every writer in this codebase produces."""
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat()


def compute_admin_chain_hash(
    *,
    seq: int,
    prev_hash: str,
    staff_user_id,
    action: str,
    target_org_id=None,
    target_type: str | None = None,
    target_id: str | None = None,
    detail: dict | None = None,
    ip: str | None = None,
    created_at: datetime,
    chain_version: int = ADMIN_CHAIN_VERSION,
) -> str:
    """The one implementation. record_admin_action writes with it and
    verify_admin_chain re-derives with it; nothing else may compute this hash."""
    event = {
        "chain_version": chain_version,
        "seq": seq,
        "staff_user_id": _as_uuid_str(staff_user_id),
        "action": action,
        "target_org_id": _as_uuid_str(target_org_id),
        "target_type": target_type,
        "target_id": None if target_id is None else str(target_id),
        "detail": detail,
        "ip": ip,
        "created_at": _as_utc_iso(created_at),
    }
    blob = json.dumps(event, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256((blob + prev_hash).encode("utf-8")).hexdigest()


def chain_head(db: Session):
    """The newest chained row's (seq, chain_hash), or ``None`` on an empty chain.

    ``seq IS NOT NULL`` excludes the rows that predate the chain — they are real
    audit rows, they are simply older than the mechanism, and they must never be
    treated as a gap.

    #498 · with no chained row left, because every one passed the retention window,
    the tail is the purge's record: the chain goes on from it rather than restarting
    at genesis, which every anchor would read as a wholesale delete.
    """
    head = db.execute(
        select(AdminAction.seq, AdminAction.chain_hash)
        .where(AdminAction.seq.isnot(None))
        .order_by(AdminAction.seq.desc())
        .limit(1)
        .with_for_update()
    ).first()
    if head is not None:
        return head
    return purged_through(db.execute(select(_purged_value())).scalar())


def admin_chain_coverage(db: Session) -> dict:
    """What the chain COVERS, without recomputing anything.

    Three reads — one counting pass, the first chained row, the tail — so the
    console can state coverage on arrival rather than implying the whole table
    is chained and only admitting otherwise once someone clicks. ``checked`` is
    False here on purpose: an unverified chain stays unverified, and this
    function has verified nothing.

    ⚠ ONE FILTERED PASS, NOT TWO COUNTS, and the measurement is the reason. The
    obvious shape — a count per WHERE clause — was written here first on the
    assumption that both could use the unique index on seq. Measured on 20,300
    rows (20,000 chained, 300 predating): ``seq IS NULL`` is an Index Only Scan
    at 6 buffers / 0.10ms, but ``seq IS NOT NULL`` matches almost the whole
    table, so the planner correctly picks a Seq Scan — 250 buffers, 2.14ms. The
    single filtered aggregate produces the SAME Seq Scan at 250 buffers and
    2.17ms, in one round trip instead of two. Same work, one statement.
    """
    unchained, chained = db.execute(
        select(
            func.count().filter(AdminAction.seq.is_(None)),
            func.count().filter(AdminAction.seq.isnot(None)),
        ).select_from(AdminAction)
    ).one()
    # #498 · the FIRST chained row, which is seq 1 until the retention purge has run.
    first = db.execute(
        select(AdminAction.created_at)
        .where(AdminAction.seq.isnot(None))
        .order_by(AdminAction.seq.asc())
        .limit(1)
    ).scalar_one_or_none()
    head = db.execute(
        select(AdminAction.seq, AdminAction.chain_hash)
        .where(AdminAction.seq.isnot(None))
        .order_by(AdminAction.seq.desc())
        .limit(1)
    ).first()
    purged = purged_through(db.execute(select(_purged_value())).scalar())
    return {
        "checked": False, "ok": None,
        "chained": int(chained), "unchained": int(unchained),
        # `kind` is None on every shape but a break. It ships on all of them so
        # the console never branches on a key that is sometimes absent.
        "kind": None,
        "first_broken_seq": None,
        "head_seq": head.seq if head else None,
        "head_hash": head.chain_hash if head else None,
        "started_at": first.isoformat() if first else None,
        # #498 · the last entry the retention purge removed, as recorded (None: nothing purged). The walk below
        # starts after it, and keeps it only if the chain really does.
        "purged_through_seq": purged.seq if purged else None,
        "detail": "not checked",
    }


def verify_admin_chain(db: Session, walk: ChainWalk | None = None, *, cov: dict | None = None) -> dict:
    """Recompute the staff audit chain and report exactly what that establishes. `walk` is a whole-chain walk already
    made, and `cov` the coverage already counted (L46 · #640 · `verify_chain_and_anchor`, so `?verify=1` walks and
    counts once); each is read here when not given.

    ``ok=None`` means NOT KNOWN, never clean, and there are two ways to get it:
    the chain is longer than the request-time bound, or there is nothing chained
    to check. ``unchained`` counts the rows written before the chain existed;
    they are reported separately and are never a failure.
    """
    cov = cov if cov is not None else admin_chain_coverage(db)
    # head/started are re-derived by the walk below, so they start empty and a
    # failure path cannot leak a stale head into a broken report.
    base = {**cov, "checked": True, "kind": None,
            "head_seq": None, "head_hash": None, "started_at": None}
    chained = cov["chained"]

    if chained == 0:
        # ⚠ NOT ok=True. G5 answered "no break was found", which is true and
        # useless: an empty chain has not been verified, it has nothing to
        # verify. It also has a sharper edge — deleting EVERY chained row lands
        # here, chain_head then returns None, and the next write restarts at
        # seq 1 against GENESIS. A wholesale delete is self-healing.
        #
        # That is the extreme of the tail-truncation limit the console copy
        # already states, so the copy is not lying; the verdict was. ok=None is
        # absence, which is what this is.
        #
        # A persisted high-water seq would make the restart detectable, and it
        # is NOT worth its cost here: it adds a write to the hot path of every
        # staff action (already +3.99ms and platform-serialised) to catch a case
        # that an operator's externally recorded head hash — which this page
        # already tells them to keep, for exactly this reason — catches better
        # and for free. A second table is also a second thing to delete. Filed,
        # not built, and the reasoning is the deliverable.
        return {**base, "ok": None, "detail": "nothing to check"}
    if chained > ADMIN_CHAIN_VERIFY_LIMIT:
        # ⚠ CARRY THE HEAD. The console tells operators to record this value
        # elsewhere so a later truncation stops being invisible, which makes it
        # load-bearing precisely when the chain is too long to recompute. G5
        # nulled it here as "conservative"; withholding the one thing the copy
        # asks for is not conservatism, it is the copy and the API disagreeing.
        # ok=None already says the chain is unverified, so nothing is endorsed.
        return {**base, "ok": None,
                "head_seq": cov["head_seq"], "head_hash": cov["head_hash"],
                "started_at": cov["started_at"],
                "detail": "chain too long to check in one request"}

    w = walk if walk is not None else walk_admin_chain(db)
    started_at = w.started_at.isoformat() if w.started_at else None
    purged_seq = w.purged.seq if w.purged else None

    def broken(kind: str, seq: int, detail: str) -> dict:
        """⚠ first_broken_seq NAMES THE ENTRY THE WORDS NAME, always.

        G5.1 set it to row.seq on the missing path while the sentence named
        expected_seq — so "entry 412 is missing" pointed the console's jump at
        413, an intact row, and an operator following it concludes the tool is
        wrong. The two are one argument now: whatever the words say, the jump
        goes there.

        On a missing entry that means the jump lands on nothing, which is the
        correct answer and reads as a bug unless the console says so — it takes
        `kind` for exactly that.
        """
        return {**base, "ok": False, "kind": kind, "first_broken_seq": seq,
                "started_at": started_at, "purged_through_seq": purged_seq, "detail": detail}

    if w.broken is not None:
        return broken(*w.broken)
    if w.head is None:
        # #498 · the purge took every chained row between the count above and this walk: nothing to check.
        return {**base, "ok": None, "detail": "nothing to check"}
    young = _purged_too_young(db, w.purged)
    if young is not None:
        return broken("missing", young, f"entry {young} is missing: it was removed as past retention, but an "
                                        "anchor dates it inside the retention window")
    return {**base, "ok": True, "detail": "sequence unbroken",
            "head_seq": w.head.seq, "head_hash": w.head.chain_hash,
            "started_at": started_at, "purged_through_seq": purged_seq}


class ChainWalk(NamedTuple):
    """What one walk established: the first break as (kind, seq, detail), or None; when it started; the last entry
    it checked; the purge record it started from; and (L46 · #640) the entry it was asked to mark, `mark_seq`, as
    it stood when the walk passed it clean (`marked`), so one walk can answer for the anchor too."""
    broken: tuple[str, int, str] | None
    started_at: datetime | None
    head: ChainPoint | None
    purged: ChainPoint | None
    mark_seq: int | None = None
    marked: ChainPoint | None = None


def walk_admin_chain(db: Session, upto_seq: int | None = None, mark_seq: int | None = None) -> ChainWalk:
    """THE WALK: every chained row (through `upto_seq`) in seq order, checked for its place, its link and its hash,
    from where the purge's record says, read in the same statement (`_purged_value`). `verify_admin_chain` reports
    it, and the retention purge runs it over the prefix it is about to remove (rework 1: a purge must never take a
    break away with the rows)."""
    q = select(AdminAction, _purged_value()).where(AdminAction.seq.isnot(None))
    if upto_seq is not None:
        q = q.where(AdminAction.seq <= upto_seq)
    rows = db.execute(q.order_by(AdminAction.seq.asc())).yield_per(1000)
    prev_hash, expected_seq = ADMIN_CHAIN_GENESIS, 1
    started_at = head = purged = marked = None
    for row, value in rows:
        if started_at is None:
            started_at = row.created_at
            start = _walk_start(row.seq, value)
            if start is None:
                purged = purged_through(value)
                # `out_of_order`: by the record, the entry before this one is the record's, which it does not follow.
                return ChainWalk(("out_of_order", row.seq, _contradiction(row.seq, purged)), started_at, None, purged,
                                 mark_seq, marked)
            purged, expected_seq, prev_hash = start
        if row.seq != expected_seq:
            return ChainWalk(("missing", expected_seq, f"entry {expected_seq} is missing"), started_at, head, purged,
                             mark_seq, marked)
        if row.prev_hash != prev_hash:
            return ChainWalk(("out_of_order", row.seq, f"entry {row.seq} does not follow the one before it"),
                             started_at, head, purged, mark_seq, marked)
        expected = compute_admin_chain_hash(
            seq=row.seq, prev_hash=prev_hash, staff_user_id=row.staff_user_id,
            action=row.action, target_org_id=row.target_org_id,
            target_type=row.target_type, target_id=row.target_id,
            detail=row.detail, ip=row.ip, created_at=row.created_at,
        )
        if expected != row.chain_hash:
            return ChainWalk(("modified", row.seq, f"entry {row.seq} was changed after it was written"),
                             started_at, head, purged, mark_seq, marked)
        prev_hash = row.chain_hash
        head = ChainPoint(row.seq, row.chain_hash)
        if row.seq == mark_seq:
            marked = head
        expected_seq += 1
    return ChainWalk(None, started_at, head, purged, mark_seq, marked)


def _through(w: ChainWalk, upto_seq: int) -> ChainWalk | None:
    """L46 · #640 · the walk through `upto_seq`, read off a longer walk that marked it, or None when it cannot be.
    The rows are walked in seq order and each break stops the walk, so the shorter walk meets the same first break
    when it falls at or before `upto_seq`; past it, the shorter walk ends at the marked entry, or where the rows ran
    out before it."""
    if w.mark_seq != upto_seq:
        return None
    if w.broken is not None and w.broken[1] <= upto_seq:
        return ChainWalk(w.broken, w.started_at, None, w.purged)
    if w.marked is not None:
        return ChainWalk(None, w.started_at, w.marked, w.purged)
    if w.broken is None and (w.head is None or w.head.seq < upto_seq):
        return ChainWalk(None, w.started_at, w.head, w.purged)
    # L46 rework 1 · R2 · past `upto_seq` without marking it: the entry was purged, so the shorter walk would have read
    # no row at all. Not derivable from this walk: the anchor check walks to its entry itself.
    return None


#: "Not given: read it." The confirmed anchor may itself be None, so None cannot mean "not given".
_READ = object()


def verify_chain_and_anchor(db: Session) -> tuple[dict, dict]:
    """`?verify=1`'s two answers from ONE walk (L46 · #640: the chain check walked the whole chain, then the anchor
    check walked to the anchored entry again). The walk marks the anchored entry; within the request-time bound only,
    as the chain check walks; past it the anchor check walks to its entry alone, as before."""
    from .anchor import latest_confirmed_admin_anchor

    # L46 rework 1 · R1 · the coverage counted and the anchor read once, and handed to both
    cov = admin_chain_coverage(db)
    anchor = latest_confirmed_admin_anchor(db)
    walk = None
    if 0 < cov["chained"] <= ADMIN_CHAIN_VERIFY_LIMIT:
        walk = walk_admin_chain(db, mark_seq=anchor.last_seq if anchor is not None else None)
    return verify_admin_chain(db, walk, cov=cov), verify_admin_anchor(db, walk, cov=cov, anchor=anchor)


def verify_admin_anchor(db: Session, walk: ChainWalk | None = None, *, cov: dict | None = None,
                        anchor=_READ) -> dict:
    """Check the staff chain against the last CONFIRMED anchor: the #143 check. `walk` is a whole-chain walk that
    marked the anchored entry (`verify_chain_and_anchor`); without one this walks to the anchored entry itself. `cov`
    and `anchor` are the coverage and the confirmed anchor already read (rework 1 · R1); each is read here when not
    given.

    ``verify_admin_chain`` answers "is this chain self-consistent". It returns
    ok=True on a truncated tail, because seq 1..N-k genuinely is consistent.
    This answers the different question: "is it still the chain we published".

    Verdicts, and the rule they follow — ok=None is ABSENCE, never success, the
    same posture verify_admin_chain already takes:

      ok=None   no confirmed anchor exists, so nothing has been witnessed. A
                'failed' receipt is a record that we tried, not evidence.
      ok=False  kind='truncated'      the head is now BEHIND the anchored seq —
                                      entries were removed from the end, or the
                                      whole chain was deleted and restarted.
                kind='modified'       the anchored range no longer recomputes to
                                      the anchored root: an entry in it was
                                      changed, or (L46 · #640) the range walks
                                      clean to a root this receipt does not
                                      name, which is a range rewritten with its
                                      hashes recomputed, a re-genesis or a
                                      receipt from another chain. The data
                                      cannot tell those three apart, so they
                                      share the one name (the last two had a
                                      name of their own until L46).
                kind='out_of_order'   (L44) the walk's word, for the same fact as
                                      ``verify_admin_chain``: an entry in the
                                      anchored range does not follow the one
                                      before it, or the purge's record is
                                      contradicted by a row still there.
                kind='missing'        (L44) the walk's word: an entry in the
                                      anchored range is gone (L46: also when
                                      the walk stops short of the anchored
                                      entry with no break), or the purge's
                                      record removed one an anchor dates inside
                                      the retention window.
      ok=True   the anchored root recomputes and the head is at or beyond it.

    ⚠ HEAD BEYOND THE ANCHOR IS NORMAL. Actions recorded since the last anchor
    are not yet witnessed — that is the "after the next anchor" in anchor.py's
    framing caution, not a fault — so ``unwitnessed`` reports how many, rather
    than the check failing on ordinary operation.
    """
    from .anchor import latest_admin_anchor, latest_confirmed_admin_anchor

    cov = cov if cov is not None else admin_chain_coverage(db)
    if anchor is _READ:
        anchor = latest_confirmed_admin_anchor(db)
    coverage_note = (
        f"the anchor covers entries {{}}..{{}}; {cov['unchained']} earlier "
        "entries predate the chain and do not carry a hash")
    base = {
        "checked": True, "ok": None, "kind": None,
        "anchored_seq": None, "anchored_root": None, "recomputed_root": None,
        "head_seq": cov["head_seq"], "unchained_before": cov["unchained"],
        "unwitnessed": None, "chain": None, "tx_hash": None, "anchored_at": None,
        "coverage": coverage_note.format("-", "-"),
    }
    if anchor is None:
        last = latest_admin_anchor(db)
        detail = ("no anchor has been published for this chain yet"
                  if last is None else
                  f"no CONFIRMED anchor: the most recent attempt is '{last.status}'")
        return {**base, "detail": detail}

    base = {**base,
            "anchored_seq": anchor.last_seq, "anchored_root": anchor.root_hash,
            "chain": anchor.chain, "tx_hash": anchor.tx_hash,
            "anchored_at": anchor.anchored_at.isoformat() if anchor.anchored_at else None,
            "unchained_before": anchor.unchained_before,
            "coverage": coverage_note.format(anchor.covers_from_seq, anchor.last_seq)}

    # #498 · first, last and the purge record in one snapshot. A record at or past a row that still exists is a break
    # (rework 1); the record is the tail only when no chained row is left. L44 · #586 · named as the walk names it
    # (`out_of_order`: by the record, the entry before the first one is the record's, which it does not follow).
    first, last, purged = _ends(db)
    if purged is not None and first is not None and first <= purged.seq:
        return {**base, "ok": False, "kind": "out_of_order", "first_broken_seq": first,    # L46 · #640 · the row
                "detail": _contradiction(first, purged)}
    head_seq = last if last is not None else (purged.seq if purged is not None else 0)
    if head_seq < anchor.last_seq:
        return {**base, "ok": False, "kind": "truncated",
                "detail": f"entry {anchor.last_seq} was published to {anchor.chain} but the "
                          f"chain now ends at entry {head_seq}: entries were removed from "
                          "the end, or the chain was deleted and restarted"}

    young = _purged_too_young(db, purged)
    if young is not None:                    # L44 rework 1 · R3 · `missing`, as verify_admin_chain names it
        return {**base, "ok": False, "kind": "missing", "first_broken_seq": young,
                "detail": f"entry {young} was removed as past retention, but an anchor dates it inside the "
                          "retention window"}
    # L44 rework 1 · R3 · the walk once, and its own break handed out: a broken range is said in the walk's word.
    # L46 · #640 · read off the chain check's walk when it marked this entry, so `?verify=1` walks once.
    walk = (walk is not None and _through(walk, anchor.last_seq)) or walk_admin_chain(db, anchor.last_seq)
    recomputed = _clean_head(walk, anchor.last_seq)
    result = {**base, "recomputed_root": recomputed,
              "unwitnessed": head_seq - anchor.last_seq}
    if recomputed is None:
        # #498 · the published entry itself passed the retention window: nothing is left to recompute it from.
        # Absence, never success (a record that equals the root proves nothing: a database writer reads both), and
        # never a break either: the purge recorded that it removed it. Read again after the walk, so a purge that
        # committed meanwhile counts too (code-review), and only from a record that no remaining row contradicts.
        first, _, late = _ends(db)
        if late is not None and (first is None or first > late.seq) and anchor.last_seq <= late.seq:
            return {**base, "unwitnessed": head_seq - anchor.last_seq,
                    "detail": f"entry {anchor.last_seq}, the last one published to {anchor.chain}, passed the "
                              "retention window and was removed; the next anchor covers the chain as it is now"}
        # Rework 1: the range named from where the walk starts, never from an entry the purge removed. L46 · #640 ·
        # from the record the walk itself read, in its own statement: `_ends` reads it again, and a purge committing
        # between the two would name the wrong start.
        start = walk.purged.seq + 1 if walk.purged is not None else 1
        if walk.broken is not None:
            kind, seq, words = walk.broken
            return {**result, "ok": False, "kind": kind, "first_broken_seq": seq,
                    "detail": f"the anchored range {start}..{anchor.last_seq} no longer recomputes: {words}"}
        # L46 · #640 · the walk stopped short with no break: the entry after the last one it checked is gone, which
        # the chain check names `missing` too (it was `modified` here, with no entry to jump to)
        gone = walk.head.seq + 1 if walk.head is not None else start
        return {**result, "ok": False, "kind": "missing", "first_broken_seq": gone,
                "detail": f"the anchored range {start}..{anchor.last_seq} no longer recomputes: "
                          f"entry {gone} is missing"}
    if recomputed != anchor.root_hash:
        # L44 rework 1 · the walk to the anchored entry was clean, so the range itself disagrees with the root: no
        # third walk to tell a break from a mismatch. L46 · #640 · `modified`: see the docstring.
        return {**result, "ok": False, "kind": "modified",
                "detail": f"the chain at entry {anchor.last_seq} no longer matches the root "
                          f"published to {anchor.chain}: the anchored range was changed and its hashes recomputed, "
                          "or this is not this chain's receipt"}
    return {**result, "ok": True,
            "detail": f"the chain matches the root published to {anchor.chain} at entry "
                      f"{anchor.last_seq}; {result['unwitnessed']} later entr"
                      f"{'y is' if result['unwitnessed'] == 1 else 'ies are'} not yet anchored"}


def _clean_head(w: ChainWalk, upto_seq: int) -> str | None:
    """A walk's recomputed head at ``upto_seq``, or None when it broke or stopped short."""
    if w.broken is not None or w.head is None or w.head.seq != upto_seq:
        return None
    return w.head.chain_hash
