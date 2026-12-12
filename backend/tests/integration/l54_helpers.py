"""L54 · helpers the Live proof tests share: a ledger seeded straight into `audit_logs`, valid V5 rows hashed with the
chain's own `compute_chain_hash`, so a test can hold 50,001 rows in seconds instead of posting them.

Seeded rows are what ingest writes for a call: hashes, bounded labels, counts and times, never text. A test that then
posts through the API is safe: ingest's `org_sequences` row is made from `max(seq) + 1` on first use.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import insert, text

from app.chain import CHAIN_VERSION_UTC_V5, GENESIS_HASH, compute_chain_hash, verdict_hash_hex
from app.db import SessionLocal, engine
from app.models import AuditLog

LOCAL_VERDICT = {"policy_breach": False, "risk_score": 0.0, "reason": "clean", "categories": [],
                 "graded_by": "rules", "confidence": 1.0, "model": None, "policy_tag": "default",
                 "escalate": False}


def seed_chain(org_id, n: int, *, start_seq: int = 1, prev: str = GENESIS_HASH, created_at: datetime | None = None,
               meta=None, event_type=None, client=None, grading_status: str = "graded") -> str:
    """Append `n` valid V5 rows to `org_id`'s chain after `start_seq - 1`, chained from `prev`. Returns the head hash.

    `meta(seq)`, `event_type(seq)` and `client(seq)` (client id, client seq) shape each row when given."""
    oid = org_id if isinstance(org_id, uuid.UUID) else uuid.UUID(str(org_id))
    base = created_at or datetime.now(timezone.utc) - timedelta(minutes=5)
    vh = verdict_hash_hex(LOCAL_VERDICT)
    db = SessionLocal()
    batch = []
    try:
        for seq in range(start_seq, start_seq + n):
            m = dict(meta(seq)) if meta else {"provider": "openai", "model": "gpt-5.6"}
            et = event_type(seq) if event_type else "interaction"
            cid, cseq = client(seq) if client else (None, None)
            row = dict(org_id=oid, seq=seq, event_id=uuid.uuid4(), client_id=cid, client_seq=cseq,
                       event_type=et, commitment_alg="hmac-sha256-v1", event_metadata=m,
                       occurred_at=base, chain_version=CHAIN_VERSION_UTC_V5,
                       prompt_hash=hashlib.sha256(f"p{seq}".encode()).hexdigest(),
                       response_hash=hashlib.sha256(f"r{seq}".encode()).hexdigest(),
                       token_count=200, policy_tag="default", agent="gpt-5.6", pii_signals=[],
                       local_verdict=LOCAL_VERDICT, verdict_hash=vh, prev_hash=prev,
                       grading_status=grading_status, created_at=base)
            h = compute_chain_hash(org_id=oid, prompt_hash=row["prompt_hash"], response_hash=row["response_hash"],
                                   token_count=200, policy_tag="default", seq=seq, prev_hash=prev, agent="gpt-5.6",
                                   chain_version=CHAIN_VERSION_UTC_V5, event_id=row["event_id"], client_id=cid,
                                   client_seq=cseq, event_type=et, commitment_alg="hmac-sha256-v1",
                                   event_metadata=m, pii_signals=[], occurred_at=base, verdict_hash=vh)
            row["chain_hash"] = h
            prev = h
            batch.append(row)
            if len(batch) == 5000:
                db.execute(insert(AuditLog), batch)
                batch = []
        if batch:
            db.execute(insert(AuditLog), batch)
        db.commit()
    finally:
        db.close()
    return prev


def stored_hash(org_id, seq: int) -> str | None:
    with engine.connect() as conn:
        return conn.execute(text("SELECT chain_hash FROM audit_logs WHERE org_id = :o AND seq = :s"),
                            {"o": str(org_id), "s": seq}).scalar()


def tamper(org_id, seq: int, *, rechain_hash: str | None = None) -> None:
    """Change a row's content (its token count) and leave its stored hashes, or also set its stored chain hash."""
    with engine.begin() as conn:
        conn.execute(text("UPDATE audit_logs SET token_count = token_count + 1 WHERE org_id = :o AND seq = :s"),
                     {"o": str(org_id), "s": seq})
        if rechain_hash is not None:
            conn.execute(text("UPDATE audit_logs SET chain_hash = :h WHERE org_id = :o AND seq = :s"),
                         {"h": rechain_hash, "o": str(org_id), "s": seq})


def scalar(sql: str, **params):
    with engine.connect() as conn:
        return conn.execute(text(sql), params).scalar()
