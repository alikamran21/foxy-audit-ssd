"""#605 · `auth.org_for_plaintext_key` (the operator scripts' lookup) accepts only the keys `require_org` accepts.

It matched an active row by candidate hash and fell back to the legacy column, but skipped the row's expiry and #500's
dead-row refusal: an expired key, or a revoked primary whose plaintext is still the column's, named its workspace in
`scripts/verify_chain.py --api-key` and `scripts/verify_anchor.py`. It now shares `require_org`'s matching. The
workspace holds (deleted, suspended) are not applied: an operator may verify a held workspace's chain.
"""
from __future__ import annotations

import datetime as dt
import uuid

from sqlalchemy import select

from app.auth import org_for_plaintext_key
from app.db import SessionLocal
from app.models import ApiKey, Organization


def _primary(db, org) -> ApiKey:
    return db.execute(select(ApiKey).where(ApiKey.org_id == uuid.UUID(org["org_id"]),
                                           ApiKey.name == "primary")).scalar_one()


def _lookup(key: str):
    db = SessionLocal()
    try:
        found = org_for_plaintext_key(db, key)
        return None if found is None else str(found.id)
    finally:
        db.close()


def test_a_live_key_names_its_workspace(make_org):
    org = make_org(access="pro")
    assert _lookup(org["api_key"]) == org["org_id"]


def test_an_expired_key_names_no_workspace(make_org):
    org = make_org(access="pro")
    db = SessionLocal()
    try:
        _primary(db, org).expires_at = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)
        db.commit()
    finally:
        db.close()
    assert _lookup(org["api_key"]) is None


def test_a_revoked_primary_names_no_workspace_by_the_legacy_column(make_org):
    """`make_org` writes the pre-#580 shape: the primary's plaintext is also `organizations.api_key_hash`."""
    org = make_org(access="pro")
    db = SessionLocal()
    try:
        _primary(db, org).status = "revoked"
        db.commit()
    finally:
        db.close()
    assert _lookup(org["api_key"]) is None


def test_a_suspended_workspace_is_still_named(make_org):
    org = make_org(access="pro")
    db = SessionLocal()
    try:
        db.get(Organization, uuid.UUID(org["org_id"])).suspended = True
        db.commit()
    finally:
        db.close()
    assert _lookup(org["api_key"]) == org["org_id"]
