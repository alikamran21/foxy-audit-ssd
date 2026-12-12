"""#580 · a new key never puts a usable hash in `organizations.api_key_hash`.

Signup, Google sign-up, regeneration and rotation each give the new key a peppered `api_keys` row, and each also wrote
the key's plain SHA-256 into the legacy column, so a second, row-blind way in stood beside every new key (#500 refused
it at request time; this stops it where it is written). The four write an unrecoverable value instead
(`auth.unusable_legacy_hash`), as checkout and the Paddle and Stripe provisioning already did. The owner, 2026-10-23:
"fix writers now"; columns already written keep their value until the Database wave.

Every reader still works, and each is driven here: `require_org` matches the key's own row first (`/v1/health`), the
rotation finds the presented key by its row, and `scripts/verify_chain.py --api-key` looks the key up as
`require_org` does (it read the column).
"""

from __future__ import annotations

import hashlib
import importlib.util
import pathlib
import re
import sys
import uuid

import pytest
from fastapi.testclient import TestClient

from app.db import SessionLocal
from app.main import app
from app.models import Organization
from app.routers import auth_google, keys

_SCRIPT = pathlib.Path(__file__).resolve().parents[2] / "scripts" / "verify_chain.py"


def _column(org_id) -> str:
    db = SessionLocal()
    try:
        return db.get(Organization, uuid.UUID(str(org_id))).api_key_hash
    finally:
        db.close()


def _sha(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()


def _health(key: str) -> int:
    with TestClient(app) as c:
        return c.get("/v1/health", headers={"Authorization": f"Bearer {key}"}).status_code


@pytest.fixture
def quiet_signup(monkeypatch):
    from app.routers import billing
    monkeypatch.setattr(billing.password_reset, "issue_reset", lambda *a, **k: None)


def _signup(email: str) -> dict:
    with TestClient(app) as c:
        r = c.post("/v1/signup", json={"email": email})
    assert r.status_code == 200, r.text
    return r.json()


def test_signup_writes_no_usable_legacy_hash(quiet_signup):
    body = _signup(f"signup-{uuid.uuid4().hex[:8]}@test.dev")
    assert _column(body["org_id"]) != _sha(body["api_key"]), "signup's key is usable through the legacy column"
    assert _health(body["api_key"]) == 200, "signup's key no longer authenticates by its row"


def test_google_sign_up_writes_no_usable_legacy_hash(monkeypatch):
    minted: list = []
    real = auth_google.secrets.token_hex

    def recorded(n):
        minted.append(real(n))
        return minted[-1]
    monkeypatch.setattr(auth_google.secrets, "token_hex", recorded)
    db = SessionLocal()
    try:
        user = auth_google._provision_google_org(db, f"g-{uuid.uuid4().hex[:8]}@test.dev", None,
                                                 sub=f"sub-{uuid.uuid4().hex}")
        db.commit()
        org_id = user.org_id
    finally:
        db.close()
    (key,) = ["foxy_sk_" + t for t in minted if len(t) == 48]
    assert _column(org_id) != _sha(key), "Google sign-up's key is usable through the legacy column"
    assert _health(key) == 200, "Google sign-up's key no longer authenticates by its row"


def test_regeneration_writes_no_usable_legacy_hash(make_org):
    org = make_org()
    db = SessionLocal()
    try:
        key, _when, _revoked = keys._rotate_org_key(db, db.get(Organization, uuid.UUID(org["org_id"])))
        db.commit()
    finally:
        db.close()
    assert _column(org["org_id"]) != _sha(key), "a regenerated key is usable through the legacy column"
    assert _column(org["org_id"]) != _sha(org["api_key"]), "the old key's hash is still in the column"
    assert _health(key) == 200 and _health(org["api_key"]) == 401


def test_rotating_the_legacy_key_writes_no_usable_legacy_hash(make_org, client):
    """`make_org` registers its key in both places, as signup did: rotating it is the legacy branch, which repointed
    the column at the replacement."""
    org = make_org()
    r = client.post("/v1/keys/rotate", headers=org["auth"])
    assert r.status_code == 200, r.text
    key = r.json()["api_key"]
    assert _column(org["org_id"]) != _sha(key), "a rotated key is usable through the legacy column"
    assert _health(key) == 200 and _health(org["api_key"]) == 401
    rotated = client.post("/v1/keys/rotate", headers={"Authorization": f"Bearer {key}"})
    assert rotated.status_code == 200, "the replacement cannot rotate itself: the rotation reads only the column"


@pytest.fixture
def verify_chain():
    spec = importlib.util.spec_from_file_location("verify_chain_script_580", _SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_chain_script_finds_a_new_keys_workspace_by_its_row(quiet_signup, verify_chain, monkeypatch, capsys):
    body = _signup(f"script-{uuid.uuid4().hex[:8]}@test.dev")
    monkeypatch.setattr(sys, "argv", ["verify_chain.py", "--api-key", body["api_key"]])
    verify_chain.main()
    out = capsys.readouterr().out
    assert f"({body['org_id']})" in out, out


def _script(name: str):
    path = pathlib.Path(__file__).resolve().parents[2] / "scripts" / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"{name}_580", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _printed_key(out: str) -> str:
    (key,) = re.findall(r"FOXY_API_KEY=(foxy_sk_[0-9a-f]{48})", out)
    return key


def test_the_seed_scripts_write_no_usable_legacy_hash(monkeypatch, capsys):
    """#580 (code review) · `seed_org.py` (the local stack's seeder) and `seed_judges.py` mint a key with its own row
    too, and wrote its plain SHA-256 into the column beside it, as the four routes did."""
    seed_org = _script("seed_org")
    monkeypatch.setattr(sys, "argv", ["seed_org.py", "--name", f"Seeded {uuid.uuid4().hex[:6]}"])
    seed_org.main()
    out = capsys.readouterr().out
    key, (org_id,) = _printed_key(out), re.findall(r"\(id=([0-9a-f-]{36})\)", out)
    assert _column(org_id) != _sha(key), "seed_org's key is usable through the legacy column"
    assert _health(key) == 200, "seed_org's key no longer authenticates by its row"

    seed_judges = _script("seed_judges")
    email = f"judge-{uuid.uuid4().hex[:8]}@test.dev"
    seed_judges.seed_one(email, "Judge 580")
    key = _printed_key(capsys.readouterr().out)
    assert _column(seed_judges._org_id(email)) != _sha(key), "seed_judges' key is usable through the legacy column"
    assert _health(key) == 200, "seed_judges' key no longer authenticates by its row"
