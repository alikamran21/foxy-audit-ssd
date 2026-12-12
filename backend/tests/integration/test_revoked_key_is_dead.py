"""#500 · a revoked primary API key is dead on every door, and a legacy key with no row still works.

`/v1/signup`, Google sign-up and key regeneration register ONE plaintext twice: as the peppered `api_keys` row
("primary") and as `organizations.api_key_hash`, the legacy plain SHA-256 the fallback in `require_org` matches.
Revoking the row in the dashboard left the column alone, so the fallback kept honouring the key: it ingested, minted
an admin hand-off, and `POST /v1/keys/rotate` turned it into a fresh active key. `make_org` builds exactly that
shape.

The fix reads the key's own row on the fallback: a token that HAS an `api_keys` row is decided by that row, and the
peppered path already refused it (revoked or expired). The fallback stays for keys with no row at all: the pre-A2
keys that 1.11.0 SDKs in the field still send.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.config import get_settings
from app.db import SessionLocal
from app.main import app
from app.models import ApiKey, Organization

_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731


def _ingest(key: str) -> int:
    rows = [{"prompt_hash": _h(f"p-{uuid.uuid4()}"), "response_hash": _h("r"),
             "token_count": 10, "policy_tag": "chat"}]
    with TestClient(app) as c:
        return c.post("/v1/logs/batch", json=rows,
                      headers={"Authorization": f"Bearer {key}"}).status_code


def _primary_id(org) -> uuid.UUID:
    db = SessionLocal()
    try:
        return db.execute(select(ApiKey.id).where(
            ApiKey.org_id == uuid.UUID(org["org_id"]), ApiKey.name == "primary")).scalar_one()
    finally:
        db.close()


def _revoke_primary(login, org) -> None:
    """Revoked the way a customer revokes it: the dashboard's DELETE, behind step-up."""
    admin = login(org["admin_email"], org["admin_password"])
    r = admin.delete(f"/v1/keys/{_primary_id(org)}")
    assert r.status_code == 200, r.text


def _active_keys(org) -> int:
    db = SessionLocal()
    try:
        return db.execute(select(func.count()).select_from(ApiKey).where(
            ApiKey.org_id == uuid.UUID(org["org_id"]), ApiKey.status == "active")).scalar_one()
    finally:
        db.close()


def test_a_revoked_primary_key_cannot_ingest(make_org, login):
    org = make_org(access="pro")
    assert _ingest(org["api_key"]) == 202                 # alive before
    _revoke_primary(login, org)
    assert _ingest(org["api_key"]) == 401


def test_a_revoked_primary_key_cannot_mint_an_admin_handoff(make_org, login, client):
    org = make_org(access="pro")
    _revoke_primary(login, org)
    r = client.post("/v1/auth/handoff", headers=org["auth"])
    assert r.status_code == 401, r.text


def test_a_revoked_primary_key_cannot_rotate_itself_back_to_life(make_org, login, client):
    org = make_org(access="pro")
    _revoke_primary(login, org)
    assert _active_keys(org) == 0
    r = client.post("/v1/keys/rotate", headers=org["auth"])
    assert r.status_code == 401, r.text
    assert _active_keys(org) == 0, "a dead key minted a live one"


def test_an_expired_primary_key_is_refused_by_the_fallback_too(make_org):
    """Expiry is the row's other way to end a key, and the fallback ignored it the same way."""
    org = make_org(access="pro")
    db = SessionLocal()
    try:
        row = db.get(ApiKey, _primary_id(org))
        row.expires_at = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)
        db.commit()
    finally:
        db.close()
    assert _ingest(org["api_key"]) == 401


def test_a_legacy_key_with_no_row_still_works_on_every_door(client):
    """A pre-A2 workspace: its only credential is `organizations.api_key_hash`. The fallback is not retired."""
    old = "foxy_sk_" + uuid.uuid4().hex + uuid.uuid4().hex
    org_id = uuid.uuid4()
    db = SessionLocal()
    try:
        db.add(Organization(id=org_id, name="Legacy Only", api_key_hash=_h(old),
                            approval_status="approved"))
        db.commit()
    finally:
        db.close()
    assert _ingest(old) == 202
    r = client.post("/v1/keys/rotate", headers={"Authorization": f"Bearer {old}"})
    assert r.status_code == 200, r.text


@pytest.fixture
def peppers(monkeypatch):
    """API_KEY_PEPPER (and PREVIOUS_API_KEY_PEPPER) for this test only; `get_settings` is cached, so it is cleared
    on the way in and out (test_api_key_pepper_rotation.py's fixture)."""
    def _set(current: str, previous: str = "") -> None:
        monkeypatch.setenv("API_KEY_PEPPER", current)
        if previous:
            monkeypatch.setenv("PREVIOUS_API_KEY_PEPPER", previous)
        else:
            monkeypatch.delenv("PREVIOUS_API_KEY_PEPPER", raising=False)
        get_settings.cache_clear()

    yield _set
    monkeypatch.undo()
    get_settings.cache_clear()


def test_a_revoked_key_stays_dead_after_a_pepper_rotation_is_retired(make_org, login, peppers):
    """Found by this branch's security review. A revoked row is never re-hashed (only a live match is), so once the
    rotation is retired (`SECRET_ROTATION_RUNBOOK.md`: PREVIOUS_API_KEY_PEPPER blanked) no candidate hash finds it,
    and the legacy column, a plain SHA-256 under no pepper, honoured the key again. The row's display prefix is under
    no pepper either."""
    org = make_org(access="pro")
    _revoke_primary(login, org)
    peppers("rotated-test-pepper", "testpepper")            # the rotation open: found by the previous pepper
    assert _ingest(org["api_key"]) == 401
    peppers("rotated-test-pepper")                          # retired: found by its prefix
    assert _ingest(org["api_key"]) == 401


def test_a_live_primary_still_reaches_its_workspace_by_the_legacy_column_after_a_retirement(make_org, peppers):
    """The prefix refuses only a dead row: a live primary whose row sits under a retired pepper still authenticates by
    the legacy column, as before this branch."""
    org = make_org(access="pro")
    peppers("rotated-test-pepper")
    assert _ingest(org["api_key"]) == 202


def test_a_revoked_row_is_found_by_its_hash_whatever_prefix_it_stores(make_org, login):
    """The fallback finds a dead row two independent ways: by its hash under the peppers the server holds, and by
    its display prefix. A row stored with another prefix (older rows, test fixtures) is still found by its hash."""
    org = make_org(access="pro")
    db = SessionLocal()
    try:
        db.get(ApiKey, _primary_id(org)).key_prefix = "older-format"
        db.commit()
    finally:
        db.close()
    _revoke_primary(login, org)
    assert _ingest(org["api_key"]) == 401


def test_revoking_a_sibling_leaves_the_legacy_primary_alive(make_org, login):
    """The check is the presented key's own row, never "any revoked key in the workspace"."""
    org = make_org(access="pro")
    admin = login(org["admin_email"], org["admin_password"])
    r = admin.post("/v1/keys", json={"name": "sibling"})
    assert r.status_code == 200, r.text
    assert admin.delete(f"/v1/keys/{r.json()['id']}").status_code == 200
    assert _ingest(org["api_key"]) == 202
