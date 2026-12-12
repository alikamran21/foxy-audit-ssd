"""Recompute an org's hash chain and print a per-row PASS/FAIL table.

    python scripts/verify_chain.py                       # first/only org
    python scripts/verify_chain.py --api-key foxy_sk_...  # specific org

Use after manually tampering a row in psql to see the chain break.
"""

from __future__ import annotations

import argparse
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sqlalchemy import select, text  # noqa: E402

from app.auth import org_for_plaintext_key  # noqa: E402
from app.chain import GENESIS_HASH, compute_chain_hash  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import AuditLog, Organization  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--api-key", help="org API key; omit to verify the first/only org")
    args = ap.parse_args()

    db = SessionLocal()
    try:
        if args.api_key:
            # #580 · by the key's own row first, as `require_org` does: a key minted since then is not in the
            # legacy column.
            org = org_for_plaintext_key(db, args.api_key)
        else:
            org = db.execute(
                select(Organization).order_by(Organization.created_at)
            ).scalars().first()

        if org is None:
            print("No organization found.")
            return

        # FORCE RLS filters even this script's role, so scope the GUC to read rows.
        db.execute(text("SELECT set_config('app.current_org', :o, true)"), {"o": str(org.id)})
        rows = db.execute(
            select(AuditLog).where(AuditLog.org_id == org.id).order_by(AuditLog.seq.asc())
        ).scalars().all()

        print(f"Verifying {len(rows)} rows for org {org.name} ({org.id})\n")
        prev = GENESIS_HASH
        expected_seq = 1
        broken = False
        for r in rows:
            # The two checks anchor.validate_chain makes BEFORE it hashes, in
            # its order and its words. Without them this script recomputed
            # every row from the running prev and never looked at the row's
            # own prev_hash or seq -- so a rewritten prev_hash (chain_hash
            # intact, having been computed from the true predecessor) and a
            # deleted row both printed CHAIN INTACT while /v1/verify named
            # the seq. A3 round 2.
            if r.seq != expected_seq:
                print(f"  seq {r.seq:>4}  FAIL  sequence gap before seq {r.seq} "
                      f"(expected seq {expected_seq})")
                broken = True
                break
            if r.prev_hash != prev:
                print(f"  seq {r.seq:>4}  FAIL  previous hash mismatch at seq {r.seq}")
                print(f"        stored prev_hash {r.prev_hash[:16]}... "
                      f"but the chain says {prev[:16]}...")
                broken = True
                break
            # The FULL row, exactly as anchor.validate_chain recomputes it. #59:
            # this call passed no chain_version and none of the capture fields,
            # so it computed a V1 hash for every V2+ row and printed CHAIN
            # BROKEN at seq 1 of every intact chain since July.
            expected = compute_chain_hash(
                org_id=org.id, prompt_hash=r.prompt_hash, response_hash=r.response_hash,
                token_count=r.token_count, policy_tag=r.policy_tag, seq=r.seq, prev_hash=prev,
                agent=r.agent, chain_version=r.chain_version or 1,
                event_id=r.event_id, client_id=r.client_id, client_seq=r.client_seq,
                event_type=r.event_type, commitment_alg=r.commitment_alg,
                event_metadata=r.event_metadata, pii_signals=r.pii_signals,
                occurred_at=r.occurred_at, verdict_hash=r.verdict_hash,
            )
            ok = expected == r.chain_hash
            print(f"  seq {r.seq:>4}  {'PASS' if ok else 'FAIL'}  {r.chain_hash[:16]}...")
            if not ok:
                print(f"        expected {expected[:16]}... but stored {r.chain_hash[:16]}...")
                broken = True
                break
            prev = r.chain_hash
            expected_seq += 1

        print("\nCHAIN INTACT" if not broken else "\nCHAIN BROKEN")
    finally:
        db.close()


if __name__ == "__main__":
    main()
