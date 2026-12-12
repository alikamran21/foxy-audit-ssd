"""L63 · helpers the evidence-pack tests share: Live proof results, receipts and staff actions written at chosen
times, each with the hash the code would give it (`proof.evidence_hash`, the staff chain's own
`compute_admin_chain_hash`), so a day's lists are known exactly. Numbers and labels only, never a record's content."""

from __future__ import annotations

import uuid
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import insert, text

from app import admin_chain, proof
from app.db import SessionLocal, engine
from app.models import AdminAction, PlatformProofCheck, ProofCheck


def at(day: date, hour: int = 5, minute: int = 0, second: int = 7) -> datetime:
    return datetime(day.year, day.month, day.day, hour, minute, second, tzinfo=timezone.utc)


def today() -> date:
    return datetime.now(timezone.utc).date()


def add_result(org_id, check: str, ran_at: datetime, result: str = "pass", evidence: dict | None = None) -> str:
    """One stored result; `org_id` None for the platform's. Returns its `evidence_hash`."""
    evidence = evidence if evidence is not None else {"n": 1}
    oid = None if org_id is None else uuid.UUID(str(org_id))
    h = proof.evidence_hash(check=check, org_id=oid, result=result, ran_at=ran_at, period_start=None,
                            period_end=None, evidence=evidence)
    row = dict(check_name=check, result=result, ran_at=ran_at, period_start=None, period_end=None,
               evidence=evidence, evidence_hash=h)
    db = SessionLocal()
    try:
        db.execute(insert(PlatformProofCheck if oid is None else ProofCheck), [row if oid is None else
                                                                              dict(row, org_id=oid)])
        db.commit()
    finally:
        db.close()
    return h


def add_receipt(org_id, kind: str, purged_at: datetime, removed: int = 3, period_days: int | None = 30) -> None:
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO deletion_receipts (org_id, kind, day, removed, period_days, cutoff, purged_at) "
                          "VALUES (:o, :k, :d, :n, :p, :c, :t)"),
                     {"o": str(org_id), "k": kind, "d": purged_at.astimezone(timezone.utc).date(), "n": removed,
                      "p": period_days, "c": None if period_days is None else purged_at - timedelta(days=period_days),
                      "t": purged_at})


def add_staff_action(staff_id, org_id, action: str, created_at: datetime) -> tuple[int, str]:
    """One chained staff action on `org_id`, as `record_admin_action` writes it but at a chosen time. Returns its
    (seq, chain_hash)."""
    db = SessionLocal()
    try:
        head = admin_chain.chain_head(db)
        seq = (head.seq + 1) if head else 1
        prev = head.chain_hash if head else admin_chain.ADMIN_CHAIN_GENESIS
        h = admin_chain.compute_admin_chain_hash(seq=seq, prev_hash=prev, staff_user_id=staff_id, action=action,
                                                 target_org_id=org_id, target_type="org", target_id=str(org_id),
                                                 detail=None, ip=None, created_at=created_at)
        db.execute(insert(AdminAction).values(staff_user_id=uuid.UUID(str(staff_id)), action=action,
                                              target_org_id=uuid.UUID(str(org_id)), target_type="org",
                                              target_id=str(org_id), detail=None, ip=None, created_at=created_at,
                                              seq=seq, prev_hash=prev, chain_hash=h))
        db.commit()
        return seq, h
    finally:
        db.close()


def digests(org_id) -> list[dict]:
    with engine.connect() as conn:
        return [dict(r._mapping) for r in conn.execute(
            text("SELECT * FROM proof_digests WHERE org_id = :o ORDER BY day"), {"o": str(org_id)})]


def make(now: datetime) -> int:
    from app import proof_digest
    db = SessionLocal()
    try:
        return proof_digest.make_digests(db, now)
    finally:
        db.close()
