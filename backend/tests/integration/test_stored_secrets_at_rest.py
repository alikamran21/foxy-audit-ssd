"""#419 (IR-7) · the OIDC client secret and the webhook signing keys, at rest.

Until this batch both were plain columns: `sso_connections.client_secret` and
`webhook_subscriptions.secret`. A backup, or any SQL read, handed over working
IdP credentials and the keys customers use to authenticate Foxy's webhooks.
Now both go under the BYOK envelope (`crypto_secrets.encrypt_secret`), bound to
`(org_id, "sso")` and to `(org_id, "webhook:<subscription id>")`:

  * the writers store only ciphertext (`client_secret_key_enc`,
    `signing_key_enc`), and with no KEK they answer 503 and write nothing;
  * the readers decrypt through one helper per table;
  * #423 · 0094 dropped the plaintext columns, once every deployment's
    `encrypt_stored_secrets --check` had exited 0, and the command with them.

Every secret below is obviously fake.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from urllib.parse import parse_qs, urlparse

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app import oidc, urlsafety, webhook_delivery
from app.config import get_settings
from app.crypto_secrets import decrypt_secret
from app.db import SessionLocal, engine
from app.main import app

SSO_SECRET = "fake-idp-client-secret-for-tests"
_CONN = {"email_domain": "acme.com", "issuer": "https://idp.acme.com",
         "client_id": "cid-123", "client_secret": SSO_SECRET, "active": True}


class _Resp:
    def __init__(self, code):
        self.status_code = code


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch):
    """`idp.acme.com` and `*.test` are not ours to resolve (test_sso.py's pattern)."""
    monkeypatch.setattr(urlsafety, "_resolve", lambda host: ["93.184.216.34"])


def _no_kek(monkeypatch) -> None:
    monkeypatch.setattr(get_settings(), "provider_key_encryption_key", "")


def _one(sql: str, **params):
    with engine.begin() as conn:                 # the superuser: past RLS
        return conn.execute(text(sql), params).mappings().first()


def test_0_no_plaintext_column_is_left():
    """#423 · the two plaintext columns are gone; only the ciphertext (and the webhook's display prefix) stays."""
    with engine.begin() as conn:
        columns = {(t, c) for t, c in conn.execute(text(
            "SELECT table_name, column_name FROM information_schema.columns "
            "WHERE table_name IN ('sso_connections', 'webhook_subscriptions')"))}
    assert ("sso_connections", "client_secret") not in columns
    assert ("webhook_subscriptions", "secret") not in columns
    assert {("sso_connections", "client_secret_key_enc"), ("webhook_subscriptions", "signing_key_enc")} <= columns


# ── the SSO round trip ───────────────────────────────────────────────────────

def _configure(login, org, **over):
    c = login(org["admin_email"], org["admin_password"])
    return c, c.put("/v1/auth/sso/connection", json={**_CONN, **over})


def _stub_idp(monkeypatch) -> list[str]:
    """The IdP, stubbed: records the client secret each token exchange is given."""
    seen: list[str] = []
    monkeypatch.setattr(oidc, "discover", lambda issuer: {
        "authorization_endpoint": "https://idp.acme.com/authorize",
        "token_endpoint": "https://idp.acme.com/token"})

    def _exchange(**kw):
        seen.append(kw["client_secret"])
        return {"id_token": "stub"}
    monkeypatch.setattr(oidc, "exchange_code", _exchange)
    monkeypatch.setattr(oidc, "decode_id_token", lambda t: {"email": "alice@acme.com", "email_verified": True})
    monkeypatch.setattr(oidc, "valid_claims", lambda *a, **k: True)
    return seen


def _sign_in(monkeypatch):
    """Discover, then the callback. Returns (the callback response, the secrets seen)."""
    seen = _stub_idp(monkeypatch)
    browser = TestClient(app)
    d = browser.post("/v1/auth/sso/discover", json={"email": "alice@acme.com"}).json()
    state = parse_qs(urlparse(d["authorize_url"]).query)["state"][0]
    r = browser.get(f"/v1/auth/sso/callback?code=abc&state={state}", follow_redirects=False)
    return r, seen


def _sso_row(org_id: str):
    return _one("SELECT client_secret_key_enc FROM sso_connections WHERE org_id = :o", o=org_id)


def test_1_the_sso_secret_is_stored_encrypted_and_sign_in_still_works(make_org, login,
                                                                       monkeypatch):
    org = make_org()
    _c, r = _configure(login, org)
    assert r.status_code == 200, r.text
    row = _sso_row(org["org_id"])
    assert SSO_SECRET not in (row["client_secret_key_enc"] or "")
    assert decrypt_secret(row["client_secret_key_enc"], org["org_id"], "sso") == SSO_SECRET

    r, seen = _sign_in(monkeypatch)
    assert r.status_code == 303, r.text
    assert seen == [SSO_SECRET], "the IdP was not handed the stored secret"


def test_1b_a_blank_secret_on_edit_keeps_the_stored_one_and_says_so(make_org, login,
                                                                    monkeypatch):
    org = make_org()
    c, r = _configure(login, org)
    assert r.status_code == 200, r.text
    r = c.put("/v1/auth/sso/connection", json={**_CONN, "client_secret": ""})
    assert r.status_code == 200, r.text
    assert c.get("/v1/auth/sso/connection").json()["has_secret"] is True
    row = _sso_row(org["org_id"])
    assert decrypt_secret(row["client_secret_key_enc"], org["org_id"], "sso") == SSO_SECRET


# ── the webhook round trip ───────────────────────────────────────────────────

def _capture(monkeypatch) -> list[tuple[str, dict]]:
    calls: list[tuple[str, dict]] = []
    monkeypatch.setattr(webhook_delivery.requests, "post",
                        lambda url, **kw: calls.append((url, kw)) or _Resp(200))
    return calls


def _create_hook(c, url="https://ex.test/hook"):
    r = c.post("/v1/webhooks", json={"url": url, "events": ["breach", "graded"]})
    assert r.status_code == 200, r.text
    return r.json()


def _hook_row(hook_id: str):
    return _one("SELECT org_id, signing_key_enc, secret_prefix, last_status "
                "FROM webhook_subscriptions WHERE id = :i", i=hook_id)


def _deliver(org_id: str) -> None:
    db = SessionLocal()
    try:
        webhook_delivery.deliver_grading(db, org_id, is_breach=True, payload={"seq": 1})
    finally:
        db.close()


def _verify(call, secret: str) -> None:
    _url, kw = call
    expected = "sha256=" + hmac.new(secret.encode(), kw["data"], hashlib.sha256).hexdigest()
    assert kw["headers"]["X-Foxy-Signature"] == expected, "the delivery is not signed with the secret"


def test_2_a_webhook_key_is_stored_encrypted_and_deliveries_are_still_signed(make_org, login,
                                                                              monkeypatch):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    created = _create_hook(c)
    row = _hook_row(created["id"])
    assert created["secret"] not in (row["signing_key_enc"] or "")
    assert decrypt_secret(row["signing_key_enc"], org["org_id"],
                          f"webhook:{created['id']}") == created["secret"]
    assert row["secret_prefix"] == created["secret"][:11]
    assert c.get("/v1/webhooks").json()[0]["secret_prefix"] == created["secret"][:11] + "…"

    calls = _capture(monkeypatch)
    _deliver(org["org_id"])
    assert len(calls) == 1
    _verify(calls[0], created["secret"])
    assert json.loads(calls[0][1]["data"])["type"] == "breach"


def test_3_a_signing_key_moved_to_another_subscription_signs_nothing(make_org, login,
                                                                     monkeypatch):
    """The label is per subscription, so a ciphertext copied into a sibling row
    of the same org decrypts cleanly and is refused on its binding."""
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    a = _create_hook(c, "https://a.test/hook")
    b = _create_hook(c, "https://b.test/hook")
    with engine.begin() as conn:
        conn.execute(text("UPDATE webhook_subscriptions SET signing_key_enc = "
                          "(SELECT signing_key_enc FROM webhook_subscriptions WHERE id = :a) "
                          "WHERE id = :b"), {"a": a["id"], "b": b["id"]})
    calls = _capture(monkeypatch)
    _deliver(org["org_id"])
    assert [url for url, _ in calls] == ["https://a.test/hook"], "the moved key signed a delivery"
    assert _hook_row(b["id"])["last_status"] == "key-unavailable"
    _verify(calls[0], a["secret"])


# ── 6 · no KEK, no plaintext ─────────────────────────────────────────────────

def test_6_with_no_kek_nothing_is_written_and_nothing_is_sent_unsigned(make_org, login,
                                                                       monkeypatch):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    created = _create_hook(c)                                  # made while the KEK was there
    _no_kek(monkeypatch)

    r = c.put("/v1/auth/sso/connection", json=_CONN)
    assert r.status_code == 503, r.text
    assert "not configured" in r.json()["detail"]
    assert _one("SELECT count(*) AS n FROM sso_connections")["n"] == 0

    r = c.post("/v1/webhooks", json={"url": "https://ex.test/second", "events": ["breach"]})
    assert r.status_code == 503, r.text
    assert "not configured" in r.json()["detail"]
    assert _one("SELECT count(*) AS n FROM webhook_subscriptions")["n"] == 1

    calls = _capture(monkeypatch)
    _deliver(org["org_id"])
    assert calls == [], "a delivery went out without its signing key"
    assert _hook_row(created["id"])["last_status"] == "key-unavailable"
    ping = c.post(f"/v1/webhooks/{created['id']}/test")
    assert ping.status_code == 200 and ping.json()["status"] == "key-unavailable"
    assert calls == []


def test_6b_a_secret_the_server_cannot_read_is_a_503_not_the_users_401(make_org, login,
                                                                        monkeypatch):
    """The problem is ours, not the person signing in: say so, and never ask the
    IdP with nothing."""
    org = make_org()
    _c, r = _configure(login, org)
    assert r.status_code == 200, r.text
    seen = _stub_idp(monkeypatch)
    browser = TestClient(app)
    d = browser.post("/v1/auth/sso/discover", json={"email": "alice@acme.com"}).json()
    state = parse_qs(urlparse(d["authorize_url"]).query)["state"][0]
    _no_kek(monkeypatch)
    r = browser.get(f"/v1/auth/sso/callback?code=abc&state={state}", follow_redirects=False)
    # L27 · a refused callback goes back to the sign-in, which reads the refusal from the session (D2)
    assert r.status_code == 303 and "sso=error" in r.headers["location"], r.text
    p = browser.get("/v1/auth/sso/pending")
    assert (p.status_code, p.json()["detail"]) == (503, "SSO is temporarily unavailable")
    assert seen == [], "the IdP was called without the client secret"


# ── 7 · withheld ─────────────────────────────────────────────────────────────

def test_7_the_new_columns_never_leave(make_org, login):
    from app.routers.account import EXPORT_WITHHELD_FIELDS
    from app.routers.admin_data import TABLE_REGISTRY, _never_exposed

    assert {"client_secret_key_enc"} <= set(EXPORT_WITHHELD_FIELDS["sso_connections"][0])
    assert {"signing_key_enc", "secret_prefix"} <= set(EXPORT_WITHHELD_FIELDS["webhook_subscriptions"][0])
    assert _never_exposed("client_secret_key_enc") and _never_exposed("signing_key_enc")
    assert "sso_connections" not in TABLE_REGISTRY
    assert "webhook_subscriptions" not in TABLE_REGISTRY

    org = make_org(access="demo")
    c, r = _configure(login, org)
    assert r.status_code == 200, r.text
    created = _create_hook(c)
    bundle = c.get("/v1/account/export")
    assert bundle.status_code == 200, bundle.text
    stored = [_sso_row(org["org_id"])["client_secret_key_enc"],
              _hook_row(created["id"])["signing_key_enc"]]
    for leak in (SSO_SECRET, created["secret"], *stored, "_key_enc", "secret_prefix"):
        assert leak not in bundle.text, leak
