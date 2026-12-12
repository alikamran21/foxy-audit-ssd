"""#580 · `organizations.api_key_hash` is cleared at request time, never by a migration (L22 rework 1, MAIN's gate).

0094 cleared the legacy column wherever a key row was created in the workspace's own transaction. A migration knows
neither pepper (0082), so it could not tell that row from one under a RETIRED pepper, which reaches its workspace only
by that column (`auth._key_owner`'s #500 paragraph): such a customer was locked out for good. Now the column is
cleared where it provably can be: a key that authenticated BY ITS ROW, whose column holds the plain SHA-256 of that
same key, in `_rehash`'s own short transaction. One write per workspace, ever, and authentication never depends on it.
"""
from __future__ import annotations

import hashlib
import uuid

from fastapi.testclient import TestClient

from app import auth
from app.db import SessionLocal
from app.main import app
from app.models import Organization

_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731


def _column(org_id) -> str:
    with SessionLocal() as db:
        return db.get(Organization, uuid.UUID(str(org_id))).api_key_hash


def _read(key: str) -> int:
    with TestClient(app) as c:
        return c.get("/v1/verify", headers={"Authorization": f"Bearer {key}"}).status_code


def test_a_key_matched_by_its_row_leaves_its_plain_column_unusable_after_one_use(make_org):
    """`make_org` writes the pre-L17 shape: the primary's plaintext in the column and in its own row."""
    org = make_org(access="pro")
    assert _column(org["org_id"]) == _h(org["api_key"])
    assert _read(org["api_key"]) == 200
    cleared = _column(org["org_id"])
    assert cleared != _h(org["api_key"]) and len(cleared) == 64, "the column still authenticates the key"
    assert _read(org["api_key"]) == 200, "the key stopped working: its row is what authenticates it"


def test_a_key_with_no_row_still_authenticates_by_the_column_and_keeps_it():
    """A pre-A2 workspace: its only credential is the column, which 1.11.0 SDKs still send."""
    old, org_id = "foxy_sk_" + uuid.uuid4().hex + uuid.uuid4().hex, uuid.uuid4()
    with SessionLocal() as db:
        db.add(Organization(id=org_id, name="Legacy Only", api_key_hash=_h(old), approval_status="approved"))
        db.commit()
    assert _read(old) == 200 and _read(old) == 200
    assert _column(org_id) == _h(old), "a key with no row lost its only way in"


def test_the_clear_never_decides_authentication(make_org, monkeypatch):
    """A clear that cannot be written (here: no connection at all) is logged and skipped; the request is answered."""
    def no_connection(url):
        raise RuntimeError("no connection for the clear")
    monkeypatch.setattr(auth, "_rehash_engine", no_connection)
    org = make_org(access="pro")
    assert _read(org["api_key"]) == 200
    assert _column(org["org_id"]) == _h(org["api_key"]), "nothing was written, so nothing changed"


def _held(sql: str, params: dict, call):
    """Run `call` in a thread while another connection holds the row `sql` locks; return what it returned."""
    import threading

    from sqlalchemy import text

    from app.db import engine
    out = {}
    holder = engine.connect()
    trans = holder.begin()
    try:
        holder.execute(text(sql), params)
        worker = threading.Thread(target=lambda: out.update(value=call()), daemon=True)
        worker.start()
        worker.join(timeout=10)
        assert not worker.is_alive(), "authentication waited on another transaction's lock"
    finally:
        trans.rollback()
        holder.close()
    return out.get("value")


def test_a_busy_workspace_row_never_holds_the_pepper_move_back(make_org, monkeypatch):
    """Code review of the rework: the clear shared the move's transaction, so a workspace row another request holds
    (an ingest's key-share lock, an evaluation's FOR UPDATE) rolled the move back with it, on every request while the
    rotation was open. The move commits on its own; the clear waits for a later use."""
    import hmac as _hmac
    org = make_org(access="pro")                 # its row is under testpepper, the previous pepper below
    monkeypatch.setenv("API_KEY_PEPPER", "rotated-test-pepper")
    monkeypatch.setenv("PREVIOUS_API_KEY_PEPPER", "testpepper")
    from app.config import get_settings
    get_settings.cache_clear()
    try:
        status = _held("SELECT 1 FROM organizations WHERE id = :o FOR UPDATE", {"o": org["org_id"]},
                       lambda: _read(org["api_key"]))
        assert status == 200
        with SessionLocal() as db:
            from sqlalchemy import select
            from app.models import ApiKey
            row = db.execute(select(ApiKey).where(ApiKey.org_id == uuid.UUID(org["org_id"]))).scalar_one()
        assert row.key_hash == _hmac.new(b"rotated-test-pepper", org["api_key"].encode(), hashlib.sha256).hexdigest(), \
            "the busy workspace row held the pepper move back"
        assert _column(org["org_id"]) == _h(org["api_key"]), "the clear went ahead past a held workspace row"
    finally:
        monkeypatch.undo()
        get_settings.cache_clear()


def test_a_workspace_row_an_insert_references_is_skipped_without_waiting_or_logging(make_org, caplog):
    """MAIN's gate of L22 rework 1: the clear writes a UNIQUE column, so it needs the workspace row FOR UPDATE, which
    an open insert into any table referencing the workspace blocks (FOR KEY SHARE, as an ingest holds). It must skip
    that row at once, not wait out the lock timeout and log on every request of a busy workspace."""
    import logging
    import time
    org = make_org(access="pro")
    t0 = time.monotonic()
    with caplog.at_level(logging.WARNING, logger=auth.log.name):
        status = _held("SELECT 1 FROM organizations WHERE id = :o FOR KEY SHARE", {"o": org["org_id"]},
                       lambda: _read(org["api_key"]))
    assert status == 200
    assert not [r for r in caplog.records if "legacy key hash" in r.getMessage()], "the skipped clear was logged"
    assert time.monotonic() - t0 < float(auth.REHASH_LOCK_TIMEOUT.rstrip("s")), "the clear waited on the held row"
    assert _column(org["org_id"]) == _h(org["api_key"]), "the clear went ahead past a held workspace row"
    assert _read(org["api_key"]) == 200
    assert _column(org["org_id"]) != _h(org["api_key"]), "once the row is free, the next use clears the column"


def test_the_column_is_kept_while_the_key_row_has_not_moved(make_org, monkeypatch):
    """The clear runs only once the row is on the current pepper: a row left on the previous one (its move held up)
    keeps the column, its way in should the previous pepper be retired first."""
    org = make_org(access="pro")                 # its row is under testpepper, the previous pepper below
    monkeypatch.setenv("API_KEY_PEPPER", "rotated-test-pepper")
    monkeypatch.setenv("PREVIOUS_API_KEY_PEPPER", "testpepper")
    from app.config import get_settings
    get_settings.cache_clear()
    try:
        status = _held("SELECT 1 FROM api_keys WHERE org_id = :o FOR UPDATE", {"o": org["org_id"]},
                       lambda: _read(org["api_key"]))
        assert status == 200
        assert _column(org["org_id"]) == _h(org["api_key"]), "the column was cleared under a row that never moved"
    finally:
        monkeypatch.undo()
        get_settings.cache_clear()
