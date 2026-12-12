"""L27 · #614 · a dead session says so in a machine-readable code, `session_gone`, beside its unchanged sentence.

Both pages sent themselves to the sign-in on four English `detail` sentences copied out of `auth.py`, so a reworded
server message would silently end the redirect. MAIN's D3 (a): one code, `"code": "session_gone"`, on every 401 that
says a session is gone, the sentences unchanged byte for byte (the desktop and the 1.11.0 SDKs read them verbatim:
`desktop/foxy_client.SESSION_EXPIRED_DETAIL`), and both pages key on the code alone. Any other 401 carries no code.
The hermetic half (tests/test_l27_session_gone_raises.py) holds every such 401 in `auth.py` to `SessionGone`.
"""
from __future__ import annotations

import base64
import json
import uuid

import itsdangerous
from fastapi.testclient import TestClient
from sqlalchemy import text

from app.config import get_settings
from app.db import SessionLocal
from app.main import app

GONE = {"code": "session_gone"}


def _sql(q: str, **kw) -> None:
    db = SessionLocal()
    try:
        db.execute(text(q), kw)
        db.commit()
    finally:
        db.close()


def _gone(r, sentence: str) -> None:
    assert r.status_code == 401, (r.status_code, r.text)
    assert r.json() == {"detail": sentence, **GONE}, r.text


def _plant(client, **values) -> None:
    """The customer session cookie rewritten with `values` (a cookie forged with the secret, or left from before)."""
    signer = itsdangerous.TimestampSigner(str(get_settings().session_secret))
    raw = client.cookies.get("session")
    data = json.loads(base64.b64decode(signer.unsign(raw.encode()))) if raw else {}
    data.update(values)
    client.cookies.set("session", signer.sign(base64.b64encode(json.dumps(data).encode())).decode())


def test_no_session_is_not_authenticated_with_the_code(client):
    _gone(client.get("/v1/auth/me"), "Not authenticated")


def test_a_cookie_with_no_readable_user_is_not_authenticated_with_the_code(make_org, login):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    _plant(c, user_id="not-a-uuid")
    _gone(c.get("/v1/auth/me"), "Not authenticated")


def test_a_revoked_session_says_so_with_the_code(make_org, login):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    _sql("UPDATE user_sessions SET revoked_at = now() WHERE org_id = cast(:o as uuid)", o=org["org_id"])
    _gone(c.get("/v1/auth/me"), "Session expired or revoked")
    _gone(c.get("/v1/stats"), "Session expired or revoked")       # resolve_org's cookie path, the same question


def test_a_session_whose_user_is_gone_says_so_with_the_code(make_org, login):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    _plant(c, user_id=str(uuid.uuid4()))
    _gone(c.get("/v1/auth/me"), "Session user no longer exists")


def test_a_disabled_account_says_so_with_the_code(make_org, login):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    _sql("UPDATE users SET disabled = true WHERE org_id = cast(:o as uuid)", o=org["org_id"])
    _gone(c.get("/v1/auth/me"), "Account disabled")


def test_a_cookie_read_of_a_suspended_workspace_says_its_hold_not_session_gone(make_org, login):
    """L33 · #618: the session is alive and the workspace is held, so the read says the hold with its own code
    (`workspace_held`), as `require_user` does, and not `session_gone`: the sign-in then says why."""
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    _sql("UPDATE organizations SET suspended = true WHERE id = cast(:o as uuid)", o=org["org_id"])
    r = c.get("/v1/stats")
    assert (r.status_code, r.json()) == (403, {"detail": "This workspace is suspended", "code": "workspace_held"})



def test_the_staff_side_carries_the_same_code():
    _gone(TestClient(app).get("/admin/v1/auth/me"), "Not authenticated")


def test_a_staff_cookie_with_a_malformed_id_is_not_authenticated_not_a_500():
    """L27 rework 1 · `require_staff` read `uuid.UUID(staff_user_id)` unguarded: a cookie forged with the secret (or left
    from another build) answered 500, and since item 4 the console's boot shows its Try again card on a 500, a loop.
    It answers as `session_user` does."""
    signer = itsdangerous.TimestampSigner(str(get_settings().staff_session_secret))
    c = TestClient(app)
    c.cookies.set("foxy_staff_session",
                  signer.sign(base64.b64encode(json.dumps({"staff_user_id": "not-a-uuid"}).encode())).decode())
    _gone(c.get("/admin/v1/auth/me"), "Not authenticated")


def test_the_desktops_sentence_is_unchanged_byte_for_byte():
    """`desktop/foxy_client.SESSION_EXPIRED_DETAIL`, read verbatim by the desktop (vault CLAUDE.md, What breaks what)."""
    import ast
    import pathlib
    src = (pathlib.Path(__file__).resolve().parents[3] / "desktop" / "foxy_client.py").read_text(encoding="utf-8")
    value = next(n.value.value for n in ast.walk(ast.parse(src)) if isinstance(n, ast.Assign)
                 and any(getattr(t, "id", "") == "SESSION_EXPIRED_DETAIL" for t in n.targets))
    assert value == "Session expired or revoked"


# ── any other 401 carries no code ─────────────────────────────────────────────

def test_a_wrong_password_carries_no_code(make_org, client):
    org = make_org(access="demo")
    r = client.post("/v1/auth/login", json={"email": org["admin_email"], "password": "not-it-1"})
    assert r.status_code == 401 and "code" not in r.json(), r.text


def test_a_wrong_api_key_carries_no_code(client):
    r = client.get("/v1/logs", headers={"Authorization": "Bearer foxy_sk_" + "0" * 64})
    assert r.status_code == 401 and "code" not in r.json(), r.text


def test_a_wrong_code_carries_no_code(make_org, client):
    r = client.post("/v1/auth/mfa", json={"email": "nobody@test.dev", "code": "000000", "challenge": "x"})
    assert r.status_code == 401 and "code" not in r.json(), r.text
