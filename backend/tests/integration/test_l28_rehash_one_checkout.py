"""L28 · #613 · `_rehash` takes one connection for its move and its clear, so a rotation waits on the pool once.

The move (a key onto the current pepper) and the clear (#580: the workspace's plain legacy column) each checked a
connection out of `_rehash_engine`'s two-connection pool, which waits a second at most: during a rotation one
authentication could wait on the pool, then on the move's row lock, then on the pool again. They are still two
transactions (the code review of L22 rework 1: sharing one rolled the move back with a refused clear), on one
connection, through one helper.
"""
from __future__ import annotations

import hashlib
import uuid

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, text

from app import auth
from app.config import get_settings
from app.db import SessionLocal, engine
from app.main import app
from app.models import Organization

_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731


def test_a_move_and_a_clear_take_one_connection(make_org, monkeypatch):
    org = make_org(access="pro")
    with engine.begin() as conn:                        # the row's pepper is not the current one: it moves
        conn.execute(text("UPDATE api_keys SET pepper_id = 'retired-for-l28' WHERE org_id = :o"), {"o": org["org_id"]})
    own = create_engine(get_settings().database_url, pool_size=2, max_overflow=0, pool_timeout=1, future=True)
    checkouts = []
    event.listen(own.pool, "checkout", lambda *a: checkouts.append(1))
    monkeypatch.setattr(auth, "_rehash_engine", lambda url: own)
    with TestClient(app) as c:
        assert c.get("/v1/verify", headers={"Authorization": f"Bearer {org['api_key']}"}).status_code == 200
    with SessionLocal() as db:
        cleared = db.get(Organization, uuid.UUID(org["org_id"])).api_key_hash
        pepper = db.execute(text("SELECT pepper_id FROM api_keys WHERE org_id = :o"), {"o": org["org_id"]}).scalar()
    assert pepper == auth.current_pepper_id(), "the move did not happen"
    assert cleared != _h(org["api_key"]), "the clear did not happen"
    assert len(checkouts) == 1, f"the move and the clear took {len(checkouts)} connections"
    own.dispose()
