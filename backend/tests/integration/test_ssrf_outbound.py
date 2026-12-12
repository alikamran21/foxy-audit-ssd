"""#367 — customer-supplied webhook and OIDC URLs are refused when they point inside.

Three customer-controlled URLs are fetched by this backend from inside the
compose network: the policy's ``notify_webhook_url`` (``org_notifications``
POSTs there), the webhook *subscriptions* (``webhook_delivery`` POSTs there
once per graded row — round 2, the one round 1 flagged and did not own), and
an SSO connection's issuer plus whatever ``token_endpoint`` its discovery
document names (``oidc`` fetches, then POSTs the client secret). Before this
fix a bare ``https://`` prefix was the whole check.

Three tiers here, and the third is the one that matters:

1. WRITE TIME — the two routers return a 422 carrying the reason.
2. FETCH TIME — the same check runs again immediately before the connection,
   because DNS can change between the save and the send. A webhook that now
   resolves privately is skipped with a bounded warning, never raised into the
   drain loop (the posture ``_post_webhook`` inherits from the pre-#367
   ``except Exception``); OIDC surfaces the status the flow already used for a
   provider it cannot reach (502 on discover, 401 on the callback).
3. REDIRECTS — neither client follows one.

Resolution is pinned through ``urlsafety._resolve`` so nothing here touches a
resolver; the literal-address cases need no pin at all.
"""
from __future__ import annotations

import hashlib
import logging
import queue
import threading
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace
from urllib import error as urlerror
from urllib import request as urlrequest

import pytest

from app import oidc, org_notifications, urlsafety, user_notifications, webhook_delivery, worker
from app.db import SessionLocal
from app.models import OrgPolicy, WebhookSubscription

PUBLIC = "93.184.216.34"
PRIVATE = "10.0.0.5"


def _pin(monkeypatch, *addrs):
    monkeypatch.setattr(urlsafety, "_resolve", lambda host: list(addrs))


def _empty_queues() -> None:
    for q in (webhook_delivery._DELIVERY_QUEUE, org_notifications._NOTICE_QUEUE,
              user_notifications._BREACH_QUEUE):
        while True:
            try:
                q.get_nowait()
            except queue.Empty:
                break


@pytest.fixture(autouse=True)
def _clean_queues():
    """#473 · the three queues are module-level, and every row graded anywhere in the run queues a webhook
    delivery, whether or not its org subscribes. ``drain_deliveries`` takes at most 500 a call. Run in file order
    in one process, 477 sat ahead of the rebinding test on Windows. On Linux the two passport render tests, which
    skip where weasyprint cannot load, grade 12 rows each, so 501 sat ahead: its delivery was never attempted and
    ``last_status`` stayed None. Reproduced here with 500 queued ahead of it (499 pass). So each test in this file
    starts and ends with all three empty."""
    _empty_queues()
    yield
    _empty_queues()


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _breach_event():
    return {"event_id": str(uuid.uuid4()), "prompt_hash": _h("p"), "response_hash": _h("r"),
            "token_count": 10, "policy_tag": "chat", "pii_signals": ["email"]}


def _set_policy(org_id, **fields):
    db = SessionLocal()
    try:
        oid = uuid.UUID(org_id)
        p = db.get(OrgPolicy, oid) or OrgPolicy(org_id=oid)
        for k, v in fields.items():
            setattr(p, k, v)
        db.add(p)
        db.commit()
    finally:
        db.close()


def _grade_and_drain(monkeypatch):
    """Grade the pending row, then drain the notice queue as the thread does;
    return every ``requests.post`` call the drain made."""
    posts = []
    monkeypatch.setattr(org_notifications.email_mod, "send_email", lambda **kw: True)
    monkeypatch.setattr(org_notifications.requests, "post",
                        lambda url, **kw: posts.append((url, kw)) or True)
    db = SessionLocal()
    try:
        rows = worker._claim_batch(db, 10, 300)
        assert rows, "expected a pending row to grade"
        worker._grade_one(db, rows[0])
        org_notifications.drain_breach_notices(db)
    finally:
        db.close()
    return posts


# ── 1 · write time: the routers say why ─────────────────────────────────────

@pytest.mark.parametrize("hook,reason", [
    ("https://127.0.0.1/", "private or internal address (127.0.0.1)"),
    ("https://[::ffff:169.254.169.254]/", "private or internal address"),
    ("https://metadata.google.internal/computeMetadata/v1/", "local or internal hostname"),
    ("http://hooks.example.com/x", "must be an https URL"),
    ("https://user:pw@hooks.example.com/x", "username or password"),
    ("https://hooks.example.com:5432/x", "default port"),
])
def test_the_policy_webhook_write_is_refused_with_the_reason(make_org, login, monkeypatch,
                                                             hook, reason):
    _pin(monkeypatch, PUBLIC)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    body = c.get("/v1/policies").json()
    r = c.put("/v1/policies", json={**body, "notify_webhook_url": hook})
    assert r.status_code == 422, r.text
    assert r.json()["detail"].startswith("notify_webhook_url ") and reason in r.json()["detail"]
    assert c.get("/v1/policies").json()["notify_webhook_url"] is None, "nothing was stored"


def test_the_policy_webhook_write_is_refused_when_the_name_resolves_privately(
        make_org, login, monkeypatch):
    _pin(monkeypatch, PUBLIC, PRIVATE)              # the rebinding shape
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    body = c.get("/v1/policies").json()
    r = c.put("/v1/policies", json={**body, "notify_webhook_url": "https://hooks.example.com/x"})
    assert r.status_code == 422 and PRIVATE in r.json()["detail"], r.text


def test_a_public_webhook_still_saves(make_org, login, monkeypatch):
    _pin(monkeypatch, PUBLIC)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    body = c.get("/v1/policies").json()
    assert c.put("/v1/policies", json={**body, "notify_webhook_url": "https://hooks.example.com/x"}
                 ).status_code == 200
    assert c.get("/v1/policies").json()["notify_webhook_url"] == "https://hooks.example.com/x"


_CONN = {"email_domain": "acme.com", "issuer": "https://idp.acme.com",
         "client_id": "cid-123", "client_secret": "shh-secret", "active": True}


@pytest.mark.parametrize("issuer,reason", [
    ("https://10.0.0.1", "private or internal address (10.0.0.1)"),
    ("https://[::1]", "private or internal address (::1)"),
    ("https://localhost", "local or internal hostname"),
    ("https://idp.acme.com:8443", "default port"),
])
def test_the_sso_issuer_write_is_refused_with_the_reason(make_org, login, monkeypatch,
                                                        issuer, reason):
    _pin(monkeypatch, PUBLIC)
    org = make_org()
    c = login(org["admin_email"], org["admin_password"])
    r = c.put("/v1/auth/sso/connection", json={**_CONN, "issuer": issuer})
    assert r.status_code == 422, r.text
    assert r.json()["detail"].startswith("issuer ") and reason in r.json()["detail"]
    assert c.get("/v1/auth/sso/connection").json()["configured"] is False


def test_the_sso_issuer_write_is_refused_when_the_name_resolves_privately(
        make_org, login, monkeypatch):
    _pin(monkeypatch, PRIVATE)
    org = make_org()
    c = login(org["admin_email"], org["admin_password"])
    r = c.put("/v1/auth/sso/connection", json=_CONN)
    assert r.status_code == 422 and PRIVATE in r.json()["detail"], r.text


# ── 2 · fetch time: the control ─────────────────────────────────────────────

def test_a_webhook_that_resolves_privately_at_send_time_is_skipped_and_logged(
        make_org, client, login, monkeypatch, caplog):
    """The DNS-rebinding case. The URL passed the write-time check (it resolved
    publicly when saved); by the time the notice is sent it resolves to
    10.0.0.5. The POST must not happen, the reason must be logged, and the drain
    must carry on — it runs on the thread that also drives the worker heartbeat."""
    _pin(monkeypatch, PUBLIC)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    body = c.get("/v1/policies").json()
    assert c.put("/v1/policies", json={**body, "notify_on_breach": "immediate",
                                       "notify_webhook_url": "https://hooks.example.com/x"}
                 ).status_code == 200                       # accepted: public at save time
    client.post("/v1/logs/batch", json=[_breach_event()], headers=org["auth"])

    _pin(monkeypatch, PRIVATE)                                # …and private at send time
    with caplog.at_level(logging.WARNING, logger="foxy.org_notify"):
        posts = _grade_and_drain(monkeypatch)

    assert posts == [], f"the POST must be skipped, got {posts}"
    skipped = [r for r in caplog.records if "webhook skipped" in r.getMessage()]
    assert skipped, [r.getMessage() for r in caplog.records]
    msg = skipped[0].getMessage()
    assert PRIVATE in msg and org["org_id"] in msg
    assert "hooks.example.com/x" not in msg, "the reason is bounded — no URL in the log"


def test_a_webhook_that_stays_public_is_posted_without_following_redirects(
        make_org, client, monkeypatch):
    """The accepting half of the fetch-time check, and item 4 of the plan: a
    public receiver answering 302 to ``http://169.254.169.254/`` is the classic
    way past a destination check, so the POST never follows one."""
    _pin(monkeypatch, PUBLIC)
    org = make_org(access="demo")
    client.post("/v1/logs/batch", json=[_breach_event()], headers=org["auth"])
    _set_policy(org["org_id"], notify_on_breach="immediate",
                notify_webhook_url="https://hooks.example.com/x")
    posts = _grade_and_drain(monkeypatch)
    assert [u for u, _ in posts] == ["https://hooks.example.com/x"]
    assert posts[0][1]["allow_redirects"] is False
    assert posts[0][1]["json"]["type"] == "policy_breach"


def test_a_stored_literal_that_predates_the_check_is_skipped_at_send_time(
        make_org, client, monkeypatch, caplog):
    """Rows written before #367 (or by hand) are not grandfathered: the send-time
    check is the one that counts, so a stored ``https://127.0.0.1/`` never fires."""
    org = make_org(access="demo")
    client.post("/v1/logs/batch", json=[_breach_event()], headers=org["auth"])
    _set_policy(org["org_id"], notify_on_breach="immediate",
                notify_webhook_url="https://127.0.0.1/hook")
    with caplog.at_level(logging.WARNING, logger="foxy.org_notify"):
        posts = _grade_and_drain(monkeypatch)
    assert posts == []
    assert any("webhook skipped" in r.getMessage() and "127.0.0.1" in r.getMessage()
               for r in caplog.records)


def _sso_login(make_org, login, monkeypatch):
    _pin(monkeypatch, PUBLIC)
    org = make_org()
    c = login(org["admin_email"], org["admin_password"])
    assert c.put("/v1/auth/sso/connection", json=_CONN).status_code == 200
    return org, c


def test_an_issuer_that_resolves_privately_at_discovery_time_is_not_fetched(
        make_org, login, client, monkeypatch):
    """Same rebinding case for OIDC. ``discover`` must refuse before opening
    the connection, and the flow answers with the 502 it already used for a
    provider it could not reach (routers/sso.py, discover_sso)."""
    _sso_login(make_org, login, monkeypatch)
    oidc._DISCOVERY_CACHE.clear()
    _pin(monkeypatch, PRIVATE)
    opened = []
    monkeypatch.setattr(oidc._OPENER, "open", lambda *a, **k: opened.append(a) or (_ for _ in ()).throw(AssertionError("must not open")))
    r = client.post("/v1/auth/sso/discover", json={"email": "alice@acme.com"})
    assert r.status_code == 502, r.text
    assert opened == [], "the discovery document must not be requested"


def test_a_discovery_document_naming_a_private_token_endpoint_is_refused(
        make_org, login, client, monkeypatch):
    """The discovery document is remote input. An issuer that is public can still
    say ``token_endpoint: https://10.0.0.5/token`` and the code exchange POSTs
    the client secret there. The endpoint is checked at the moment of use and
    the callback answers with its existing 401 (routers/sso.py, sso_callback)."""
    _sso_login(make_org, login, monkeypatch)
    monkeypatch.setattr(oidc, "discover", lambda issuer: {
        "authorization_endpoint": "https://idp.acme.com/authorize",
        "token_endpoint": "https://10.0.0.5/token"})
    r = client.post("/v1/auth/sso/discover", json={"email": "alice@acme.com"})
    assert r.status_code == 200 and r.json()["sso"], r.text
    from urllib.parse import parse_qs, urlparse
    state = parse_qs(urlparse(r.json()["authorize_url"]).query)["state"][0]
    opened = []
    monkeypatch.setattr(oidc._OPENER, "open", lambda *a, **k: opened.append(a) or (_ for _ in ()).throw(AssertionError("must not open")))
    r = client.get("/v1/auth/sso/callback", params={"code": "c", "state": state}, follow_redirects=False)
    # L27 · a refused callback goes back to the sign-in, which reads the refusal from the session (D2)
    assert r.status_code == 303 and "sso=error" in r.headers["location"], r.text
    assert client.get("/v1/auth/sso/pending").status_code == 401
    assert opened == [], "the client secret must not be POSTed to a private endpoint"


def test_the_authorization_endpoint_is_not_the_servers_to_judge(
        make_org, login, client, monkeypatch):
    """Round 1 checked ``authorization_endpoint`` too, and the gate struck it:
    the server never connects to it — it goes into the browser redirect — so
    the check bought no SSRF protection and would 502 an IdP whose login host
    is on a non-443 port or unresolvable from Foxy's VM. Only what this
    process fetches is judged; the redirect target is passed through."""
    _sso_login(make_org, login, monkeypatch)
    monkeypatch.setattr(oidc, "discover", lambda issuer: {
        "authorization_endpoint": "https://login.acme.internal:8443/authorize",
        "token_endpoint": "https://idp.acme.com/token"})
    r = client.post("/v1/auth/sso/discover", json={"email": "alice@acme.com"})
    assert r.status_code == 200 and r.json()["sso"], r.text
    assert r.json()["authorize_url"].startswith("https://login.acme.internal:8443/authorize?")


# ── 2b · the subscriptions webhook (round 2, the third URL) ─────────────────
#
# `routers/webhooks.py` stores a URL and `webhook_delivery._deliver_one` POSTs
# to it once per graded row — and once more from the `/test` ping route. Same
# two checks as the policy hook; a refusal lands in `last_status` the way a
# failed delivery does ("error"), as "refused".


def _subscribe(c, url="https://hooks.example.com/sub"):
    r = c.post("/v1/webhooks", json={"url": url, "events": ["breach", "graded"]})
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _grade_and_deliver(monkeypatch):
    """Grade the pending row, drain the delivery queue as the thread does;
    return every ``requests.post`` the delivery made."""
    posts = []
    monkeypatch.setattr(webhook_delivery.requests, "post",
                        lambda url, **kw: posts.append((url, kw)) or SimpleNamespace(status_code=200))
    db = SessionLocal()
    try:
        for row in worker._claim_batch(db, 10, 300):
            worker._grade_one(db, row)
        webhook_delivery.drain_deliveries(db)
    finally:
        db.close()
    return posts


def _sub_row(wid):
    db = SessionLocal()
    try:
        return db.get(WebhookSubscription, uuid.UUID(wid))
    finally:
        db.close()


@pytest.mark.parametrize("url,reason", [
    ("https://127.0.0.1/", "private or internal address (127.0.0.1)"),
    ("https://169.254.169.254/latest/meta-data/", "private or internal address"),
    ("https://foxy-db/", "local or internal hostname"),
    ("http://hooks.example.com/x", "must be an https URL"),
    ("https://hooks.example.com:6379/x", "default port"),
])
def test_the_subscription_write_is_refused_with_the_reason(make_org, login, monkeypatch,
                                                           url, reason):
    _pin(monkeypatch, PUBLIC)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    r = c.post("/v1/webhooks", json={"url": url, "events": ["breach"]})
    assert r.status_code == 422, r.text
    assert r.json()["detail"].startswith("url ") and reason in r.json()["detail"]
    assert c.get("/v1/webhooks").json() == [], "nothing was stored"


def test_the_subscription_write_is_refused_when_the_name_resolves_privately(
        make_org, login, monkeypatch):
    _pin(monkeypatch, PUBLIC, PRIVATE)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    r = c.post("/v1/webhooks", json={"url": "https://hooks.example.com/sub", "events": ["breach"]})
    assert r.status_code == 422 and PRIVATE in r.json()["detail"], r.text


def test_a_subscription_that_resolves_privately_at_delivery_time_is_recorded_not_posted(
        make_org, login, client, monkeypatch, caplog):
    """The rebinding case for the third URL. Stored while public; private by
    the time a graded row is delivered. No POST, ``last_status`` = "refused"
    and ``last_delivery_at`` set exactly as a failed delivery would be, the
    reason logged bounded, and the drain carries on."""
    _pin(monkeypatch, PUBLIC)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    wid = _subscribe(c)
    client.post("/v1/logs/batch", json=[_breach_event()], headers=org["auth"])

    _pin(monkeypatch, PRIVATE)
    with caplog.at_level(logging.WARNING, logger="foxy.webhooks"):
        posts = _grade_and_deliver(monkeypatch)

    assert posts == [], f"the POST must be skipped, got {posts}"
    row = _sub_row(wid)
    assert row.last_status == "refused" and row.last_delivery_at is not None
    refused = [r.getMessage() for r in caplog.records if "delivery refused" in r.getMessage()]
    assert refused and PRIVATE in refused[0] and wid in refused[0], caplog.records
    assert "hooks.example.com/sub" not in refused[0], "the reason is bounded — no URL in the log"
    assert c.get("/v1/webhooks").json()[0]["last_status"] == "refused"


def test_a_subscription_that_stays_public_is_posted_without_following_redirects(
        make_org, login, client, monkeypatch):
    _pin(monkeypatch, PUBLIC)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    wid = _subscribe(c)
    client.post("/v1/logs/batch", json=[_breach_event()], headers=org["auth"])
    posts = _grade_and_deliver(monkeypatch)
    assert [u for u, _ in posts] == ["https://hooks.example.com/sub"]
    assert posts[0][1]["allow_redirects"] is False
    assert _sub_row(wid).last_status == "200"


def test_the_test_ping_reports_a_refused_destination_instead_of_sending(
        make_org, login, monkeypatch):
    """`POST /v1/webhooks/{id}/test` goes through the same ``_deliver_one``, so a
    subscription that has gone private since it was created reports "refused"
    — the route reports status, it does not raise — and nothing is sent."""
    _pin(monkeypatch, PUBLIC)
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    wid = _subscribe(c)
    _pin(monkeypatch, PRIVATE)
    sent = []
    monkeypatch.setattr(webhook_delivery.requests, "post",
                        lambda url, **kw: sent.append(url) or SimpleNamespace(status_code=200))
    r = c.post(f"/v1/webhooks/{wid}/test")
    assert r.status_code == 200 and r.json()["status"] == "refused", r.text
    assert sent == []
    assert _sub_row(wid).last_status == "refused"


def _stand_in(sub_id: str, url: str) -> SimpleNamespace:
    """A subscription as `_deliver_one` reads it: its signing key under the KEK (#423 · 0094 dropped the legacy
    plaintext these stand-ins carried)."""
    from app.crypto_secrets import encrypt_secret
    org_id = uuid.uuid4()
    return SimpleNamespace(id=sub_id, url=url, org_id=org_id,
                           signing_key_enc=encrypt_secret("s3cret", org_id, webhook_delivery.webhook_label(sub_id)))


def test_deliver_one_records_a_refusal_the_way_it_records_a_failure(monkeypatch, caplog):
    """No rows, no queue: ``_deliver_one`` alone, with a stand-in subscription.
    "refused" sits next to "error" — both are words ``deliver_grading`` stores
    in ``last_status`` and the desktop's ``_delivery_tone`` reads as failed.
    Would be in the stdlib tier, but ``webhook_delivery`` imports sqlalchemy at
    module scope and CI's hermetic job does not install it."""
    sub = _stand_in("sub-1", "https://[::ffff:10.0.0.1]/hook")
    sent = []
    monkeypatch.setattr(webhook_delivery.requests, "post",
                        lambda url, **kw: sent.append(url) or SimpleNamespace(status_code=200))
    with caplog.at_level(logging.WARNING, logger="foxy.webhooks"):
        assert webhook_delivery._deliver_one(sub, "breach", {"seq": 1}) == "refused"
    assert sent == []
    assert any("delivery refused for sub sub-1" in r.getMessage() for r in caplog.records)

    def _boom(*_a, **_kw):
        raise ConnectionError("dead receiver")
    monkeypatch.setattr(webhook_delivery.requests, "post", _boom)
    ok = _stand_in("sub-2", "https://[2606:4700::1111]/hook")
    assert webhook_delivery._deliver_one(ok, "breach", {"seq": 1}) == "error"


# ── 2c · an unchanged policy hook is not re-judged on every save (round 2) ──

def test_a_policy_save_that_leaves_a_legacy_hook_alone_is_not_blocked_by_it(
        make_org, login, monkeypatch):
    """The dashboard round-trips the stored ``notify_webhook_url`` on every
    policy PUT. A tenant whose pre-#367 hook is ``http://`` must still be able
    to change ``enforcement_mode``; the hook is not this request's business and
    is not even resolved. The send-time check is what refuses it, and does."""
    org = make_org(access="demo")
    _set_policy(org["org_id"], notify_webhook_url="http://legacy.example.com/hook")
    c = login(org["admin_email"], org["admin_password"])
    body = c.get("/v1/policies").json()
    assert body["notify_webhook_url"] == "http://legacy.example.com/hook"

    def _no(_host):
        raise AssertionError("an unchanged hook must not be resolved")
    monkeypatch.setattr(urlsafety, "_resolve", _no)
    new_mode = "monitor" if body["enforcement_mode"] != "monitor" else "flag"
    r = c.put("/v1/policies", json={**body, "enforcement_mode": new_mode})
    assert r.status_code == 200, r.text
    got = c.get("/v1/policies").json()
    assert got["enforcement_mode"] == new_mode
    assert got["notify_webhook_url"] == "http://legacy.example.com/hook", "left exactly as stored"

    # Changing it IS this request's business.
    r = c.put("/v1/policies", json={**body, "notify_webhook_url": "https://127.0.0.1/hook"})
    assert r.status_code == 422 and "127.0.0.1" in r.json()["detail"], r.text
    assert c.get("/v1/policies").json()["notify_webhook_url"] == "http://legacy.example.com/hook"


# ── 3 · redirects ───────────────────────────────────────────────────────────

def test_the_oidc_opener_refuses_every_redirect():
    """A loopback server answers 302 to its own /landed. The opener is exercised
    directly — the destination check in front of it would refuse loopback before
    any connection, which is a different test — and must surface the 302 as an
    error without ever requesting the target."""
    handler = next(h for h in oidc._OPENER.handlers
                   if isinstance(h, urlrequest.HTTPRedirectHandler))
    assert type(handler) is oidc._NoRedirect, "the stock follower must be replaced, not joined"

    seen: list[str] = []

    class _Hop(BaseHTTPRequestHandler):
        def do_GET(self):                                     # noqa: N802 — stdlib name
            seen.append(self.path)
            if self.path == "/landed":
                self.send_response(200); self.end_headers(); self.wfile.write(b"LANDED")
                return
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{self.server.server_port}/landed")
            self.end_headers()

        def log_message(self, *_):
            pass

    srv = HTTPServer(("127.0.0.1", 0), _Hop)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        with pytest.raises(urlerror.HTTPError) as e:
            oidc._OPENER.open(f"http://127.0.0.1:{srv.server_port}/start", timeout=5)
        assert e.value.code == 302
        assert seen == ["/start"], f"the redirect target must never be requested: {seen}"
        # And the stock opener, for contrast, walks straight through it.
        with urlrequest.urlopen(f"http://127.0.0.1:{srv.server_port}/start", timeout=5) as r:  # noqa: S310
            assert r.read() == b"LANDED"
        assert seen == ["/start", "/start", "/landed"]
    finally:
        srv.shutdown()
        srv.server_close()
