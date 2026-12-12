"""L54 · chain checkpoints: verify a long chain from where it was last recomputed (f5-live-proof.md, Amendment 1).

`GET /v1/verify` recomputes a chain on request only up to `routers.verify.VERIFY_LIMIT` rows (about 4 s per 50,000 on
the PC, 2026-11-08). Above that it used to skip. Now the proof job (`app.proof`) recomputes every workspace's chain
and leaves a checkpoint: "the chain recomputed up to seq N, and the hash there was H". A request recomputes only the
rows after the newest TRUSTED checkpoint, after checking the stored hash at N is still H.

TRUSTED, AND WHY A PLANTED ONE CANNOT HIDE A CHANGE FOR LONG
-----------------------------------------------------------
A lineage is one recompute from genesis and the checkpoints later passes made from it. A checkpoint is trusted when
it is in the workspace's newest lineage that is not retired and whose recompute from genesis is no more than
`TRUST_DAYS` old. Its stored hash is compared at every use, so a rewrite re-chained over its seq is seen at the next
request or pass. What a checkpoint cannot see is a row changed BEFORE it with every stored hash left alone (or a
checkpoint planted by someone who can write the database). The weekly recompute from genesis trusts nothing: it
recomputes every row, compares its running hash with every checkpoint and every confirmed anchor root on the way, and
a failure retires every checkpoint of the workspace. It runs on the workspace's slot day (its id's SHA-256 mod 7), the
first pass that day in the worker process, whatever the database says about earlier recomputes, so database writes
cannot postpone it. The window is therefore at most 7 days, and the proof job's evidence states
`recomputed_from_genesis_at`. The customer's export and the offline verifier remain the full proof.

Only `app.proof` writes checkpoints. Reads run in whatever transaction the caller holds: a request's is scoped to its
workspace as the confined role (posture A), the worker's is the login role.
"""

from __future__ import annotations

import hashlib
import uuid
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from .chain import GENESIS_HASH, hash_for_row
from .models import AuditLog, ChainCheckpoint

#: A checkpoint is trusted only while its lineage's recompute from genesis is younger than this.
TRUST_DAYS = 8
#: Each workspace's chain is recomputed from genesis at least this often (its slot day, `genesis_slot`).
GENESIS_EVERY_DAYS = 7


@dataclass
class Walk:
    """The result of recomputing a stretch of a chain. `at` is the seq a break or a disagreement is named at."""
    ok: bool
    at: int | None
    detail: str
    last_seq: int
    last_hash: str
    rows: int


def walk(db: Session, org_id, *, after_seq: int = 0, prev_hash: str = GENESIS_HASH, upto_seq: int | None = None,
         expect: dict[int, list[tuple[str, str]]] | None = None) -> Walk:
    """Recompute the rows after `after_seq`, chained from `prev_hash`, up to `upto_seq` (or the last row).

    Each row must follow the one before (no gap), carry the previous row's hash as `prev_hash`, and hash to its stored
    `chain_hash` (`chain.hash_for_row`). The detail strings are `GET /v1/verify`'s. `expect` maps a seq to the hashes
    that must equal the chain's there: (`checkpoint` or `anchor`, hash), compared after the row itself checks."""
    conditions = [AuditLog.org_id == org_id, AuditLog.seq > after_seq]
    if upto_seq is not None:
        conditions.append(AuditLog.seq <= upto_seq)
    rows = db.execute(select(AuditLog).where(*conditions).order_by(AuditLog.seq.asc())).scalars().yield_per(1000)
    prev, expected_seq, count = prev_hash, after_seq + 1, 0
    for row in rows:
        if row.seq != expected_seq:
            return Walk(False, row.seq, f"sequence gap before seq {row.seq}", expected_seq - 1, prev, count)
        if row.prev_hash != prev:
            return Walk(False, row.seq, f"previous hash mismatch at seq {row.seq}", expected_seq - 1, prev, count)
        if hash_for_row(row, prev) != row.chain_hash:
            return Walk(False, row.seq, f"chain hash mismatch at seq {row.seq}", expected_seq - 1, prev, count)
        for kind, want in (expect or {}).get(row.seq, ()):
            if want != row.chain_hash:
                what = "confirmed anchor" if kind == "anchor" else "checkpoint"
                return Walk(False, row.seq, f"{what} at seq {row.seq} disagrees with the chain recomputed from "
                            f"genesis", row.seq, row.chain_hash, count + 1)
        prev = row.chain_hash
        expected_seq += 1
        count += 1
    return Walk(True, None, "chain intact", expected_seq - 1, prev, count)


def stored_hash(db: Session, org_id, seq: int) -> str | None:
    return db.execute(select(AuditLog.chain_hash).where(AuditLog.org_id == org_id, AuditLog.seq == seq)).scalar()


def trusted_checkpoint(db: Session, org_id, *, now: datetime | None = None) -> ChainCheckpoint | None:
    """The newest checkpoint (highest seq) of the workspace's newest lineage that is not retired and whose recompute
    from genesis is no more than `TRUST_DAYS` old, or None."""
    now = now or datetime.now(timezone.utc)
    newest = db.execute(
        select(ChainCheckpoint.lineage_id).where(ChainCheckpoint.org_id == org_id,
                                                 ChainCheckpoint.retired_at.is_(None))
        .order_by(ChainCheckpoint.genesis_at.desc(), ChainCheckpoint.made_at.desc()).limit(1)
    ).scalar()
    if newest is None:
        return None
    cp = db.execute(
        select(ChainCheckpoint).where(ChainCheckpoint.org_id == org_id, ChainCheckpoint.lineage_id == newest,
                                      ChainCheckpoint.retired_at.is_(None))
        .order_by(ChainCheckpoint.seq.desc(), ChainCheckpoint.made_at.desc()).limit(1)
    ).scalars().first()
    if cp is None or _aware(cp.genesis_at) < now - timedelta(days=TRUST_DAYS):
        return None
    return cp


def _aware(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def genesis_slot(org_id) -> int:
    """The workspace's day of the week for its recompute from genesis: its id's SHA-256, mod 7."""
    oid = org_id if isinstance(org_id, uuid.UUID) else uuid.UUID(str(org_id))
    return int(hashlib.sha256(oid.bytes).hexdigest(), 16) % 7


def day_index(now: datetime) -> int:
    """Days since 1970-01-01 (UTC), mod 7: the slot a day belongs to."""
    return (now.astimezone(timezone.utc).date() - date(1970, 1, 1)).days % 7


def expectations(db: Session, org_id, upto_seq: int, *, after_seq: int = 0) -> dict[int, list[tuple[str, str]]]:
    """Every checkpoint (retired too) and every confirmed anchor root of the workspace in (after_seq, upto_seq]."""
    out: dict[int, list[tuple[str, str]]] = {}
    for seq, h in db.execute(text(
            "SELECT seq, chain_hash FROM chain_checkpoints WHERE org_id = :o AND seq > :a AND seq <= :u"),
            {"o": org_id, "a": after_seq, "u": upto_seq}):
        out.setdefault(int(seq), []).append(("checkpoint", h))
    for seq, h in db.execute(text(
            "SELECT last_seq, root_hash FROM chain_anchors WHERE org_id = :o AND status = 'confirmed' "
            "AND last_seq > :a AND last_seq <= :u"), {"o": org_id, "a": after_seq, "u": upto_seq}):
        out.setdefault(int(seq), []).append(("anchor", h))
    return out


def retire(db: Session, org_id, now: datetime) -> int:
    """Set `retired_at` on every checkpoint of the workspace not yet retired. No commit."""
    return db.execute(update(ChainCheckpoint)
                      .where(ChainCheckpoint.org_id == org_id, ChainCheckpoint.retired_at.is_(None))
                      .values(retired_at=now)).rowcount or 0


def add(db: Session, org_id, *, lineage_id, seq: int, chain_hash: str, method: str, from_seq: int,
        rows_recomputed: int, genesis_at: datetime, now: datetime) -> ChainCheckpoint:
    """Stage one checkpoint. No commit."""
    cp = ChainCheckpoint(org_id=org_id, lineage_id=lineage_id, seq=seq, chain_hash=chain_hash, method=method,
                         from_seq=from_seq, rows_recomputed=rows_recomputed, genesis_at=genesis_at, made_at=now)
    db.add(cp)
    return cp


__all__ = ["TRUST_DAYS", "GENESIS_EVERY_DAYS", "Walk", "walk", "stored_hash", "trusted_checkpoint", "genesis_slot",
           "day_index", "expectations", "retire", "add"]
