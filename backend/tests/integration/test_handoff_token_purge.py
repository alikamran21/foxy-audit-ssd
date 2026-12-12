"""#449 · `auth_handoff_tokens` is purged a day past each token's `expires_at`, in the worker's maintenance pass.

At 17d454a4 nothing deleted a handoff token: a row (a hash, an admin, timestamps) was written by every desktop
sign-in and kept forever, redeemed or not. A token lives two minutes, or as long as the code issued to it, and past
its expiry it can neither be redeemed nor hold the handoff's once-a-minute record (`_last_handoff_code` counts a
code issued in the last minute, on a token that expires after it). `usage.purge_handoff_tokens` removes it once
`handoff_tokens_retention_days` (1) have passed since then; `run_once` calls it beside `purge_login_events`.

The boundary rows sit two hours either side of the cutoff, as in `test_login_events_retention.py`: CI pins Postgres
to America/Los_Angeles, and `now() - make_interval(days => 1)` keeps wall-clock time across a DST change, so the
cutoff is 24 h ± 1 h for a week each spring and autumn.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import uuid

from sqlalchemy import select

from app import usage
from app.db import SessionLocal
from app.models import AuthHandoffToken, User


def _admin(make_org) -> tuple[uuid.UUID, uuid.UUID]:
    org = make_org()
    db = SessionLocal()
    try:
        user = db.execute(select(User).where(User.email == org["admin_email"])).scalars().one()
        return user.id, user.org_id
    finally:
        db.close()


def _plant(db, user_id, org_id, label: str, expired: dt.timedelta, *, used: bool = False, code: bool = False):
    """A token whose `expires_at` is `expired` ago (negative: still ahead). Its hash is of its label, so the
    rows are told apart after the purge without holding a raw token."""
    now = dt.datetime.now(dt.timezone.utc)
    expires_at = now - expired
    db.add(AuthHandoffToken(
        token_hash=hashlib.sha256(label.encode("utf-8")).hexdigest(),
        user_id=user_id, org_id=org_id, expires_at=expires_at,
        used_at=(expires_at - dt.timedelta(minutes=1)) if used else None,
        code_hash=hashlib.sha256(b"a burned code").hexdigest() if code else None,
        code_expires_at=expires_at if code else None,
    ))


def _left(db) -> set[str]:
    hashes = set(db.execute(select(AuthHandoffToken.token_hash)).scalars())
    return {label for label in LABELS if hashlib.sha256(label.encode("utf-8")).hexdigest() in hashes}


LABELS = ("two-days-past", "a-day-and-two-hours-past", "used-two-days-past", "burned-code-two-days-past",
          "twenty-two-hours-past", "an-hour-past", "still-ahead", "code-still-ahead")


def _plant_all(db, user_id, org_id) -> None:
    _plant(db, user_id, org_id, "two-days-past", dt.timedelta(days=2))
    _plant(db, user_id, org_id, "a-day-and-two-hours-past", dt.timedelta(days=1, hours=2))
    _plant(db, user_id, org_id, "used-two-days-past", dt.timedelta(days=2), used=True)
    _plant(db, user_id, org_id, "burned-code-two-days-past", dt.timedelta(days=2), code=True)
    _plant(db, user_id, org_id, "twenty-two-hours-past", dt.timedelta(hours=22))
    _plant(db, user_id, org_id, "an-hour-past", dt.timedelta(hours=1))
    _plant(db, user_id, org_id, "still-ahead", -dt.timedelta(minutes=2))
    _plant(db, user_id, org_id, "code-still-ahead", -dt.timedelta(minutes=5), code=True)
    db.commit()


KEPT = {"twenty-two-hours-past", "an-hour-past", "still-ahead", "code-still-ahead"}


def test_the_purge_removes_only_tokens_more_than_a_day_past_their_expiry(make_org):
    user_id, org_id = _admin(make_org)
    db = SessionLocal()
    try:
        _plant_all(db, user_id, org_id)
        removed = usage.purge_handoff_tokens(db, 1)
        assert _left(db) == KEPT, sorted(_left(db))
        assert removed == len(LABELS) - len(KEPT), removed
    finally:
        db.close()


def test_run_once_purges_them_with_a_day_of_grace(make_org):
    """Through the worker's pass, so the window the call site passes is what is under test, to within two hours:
    a purge with no grace takes the token that expired twenty-two hours ago, one with two days keeps the one a day
    and two hours past."""
    user_id, org_id = _admin(make_org)
    db = SessionLocal()
    try:
        _plant_all(db, user_id, org_id)
        usage.run_once(db)                      # the worker's maintenance pass
        assert _left(db) == KEPT, sorted(_left(db))
    finally:
        db.close()


def test_a_token_in_use_survives_the_pass(make_org):
    """The purge touches nothing a sign-in can still reach: a token minted by `/v1/auth/handoff` just now is
    there after the pass."""
    from fastapi.testclient import TestClient
    from app.main import app

    org = make_org()
    minted = TestClient(app).post("/v1/auth/handoff", headers={"Authorization": f"Bearer {org['api_key']}"})
    assert minted.status_code == 200, minted.text
    db = SessionLocal()
    try:
        usage.run_once(db)
        rows = db.execute(select(AuthHandoffToken)).scalars().all()
        assert len(rows) == 1 and rows[0].token_hash == hashlib.sha256(
            minted.json()["token"].encode("utf-8")).hexdigest()
    finally:
        db.close()
