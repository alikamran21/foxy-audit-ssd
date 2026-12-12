"""New-device sign-in alerts (P3 §3).

The alert must fire on a genuinely new device, never on every login, and must be
sent from the notifications thread rather than inside the sign-in request — a
sign-in that waits on a mail provider is a sign-in that fails when the provider
does.

#398 · that thread runs in the WORKER container, so the sign-in stages a
durable `notifications` marker (kind `new_device`, `target_type`
`email_pending`, `target_id` the session) instead of an in-process queue item;
`_queued()` reads the markers back. The sending is `send_new_device_alerts`.
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

from app import user_notifications as un
from app.db import engine
from app.main import app

CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")
IPHONE = ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 "
          "(KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1")


def _queued() -> list[dict]:
    """The alerts the sign-in STAGED for the worker (#398): the pending
    `notifications` markers, joined to the session each one names, in the
    shape the old in-process queue item had. Consumes them, like get_nowait."""
    with engine.begin() as conn:
        rows = [dict(r) for r in conn.execute(text(
            "SELECT n.id, u.email, s.ip, s.user_agent, n.target_id AS session_id "
            "FROM notifications n JOIN users u ON u.id = n.user_id "
            "LEFT JOIN user_sessions s ON s.id = CAST(n.target_id AS uuid) "
            "WHERE n.kind = 'new_device' AND n.target_type = 'email_pending' "
            "ORDER BY n.created_at")).mappings()]
        conn.execute(text("DELETE FROM notifications WHERE kind = 'new_device'"))
    return rows


def _login(email, pw, ua):
    return TestClient(app).post("/v1/auth/login", json={"email": email, "password": pw},
                                headers={"user-agent": ua})


def test_first_ever_login_is_not_a_new_device(make_org):
    """Telling somebody who just made an account that a stranger signed in is a lie."""
    org = make_org()
    assert _login(org["admin_email"], org["admin_password"], CHROME).status_code == 200
    assert _queued() == []


def test_same_device_twice_alerts_nobody(make_org):
    org = make_org()
    _login(org["admin_email"], org["admin_password"], CHROME)
    _login(org["admin_email"], org["admin_password"], CHROME)
    _login(org["admin_email"], org["admin_password"], CHROME)
    assert _queued() == [], "alerting on every login trains people to ignore the alert"


def test_a_genuinely_new_device_queues_one_alert(make_org):
    org = make_org()
    _login(org["admin_email"], org["admin_password"], CHROME)   # known device
    assert _queued() == []
    assert _login(org["admin_email"], org["admin_password"], IPHONE).status_code == 200
    items = _queued()
    assert len(items) == 1
    assert items[0]["email"] == org["admin_email"]
    assert items[0]["user_agent"] == IPHONE
    assert items[0]["session_id"], "the alert must name the session it is about"


def test_returning_to_a_known_device_is_silent(make_org):
    org = make_org()
    _login(org["admin_email"], org["admin_password"], CHROME)
    _login(org["admin_email"], org["admin_password"], IPHONE)
    _queued()
    _login(org["admin_email"], org["admin_password"], CHROME)   # back to the old one
    assert _queued() == []


def test_failed_logins_do_not_establish_a_device(make_org):
    """A wrong password must not teach the system to trust that device."""
    org = make_org()
    _login(org["admin_email"], org["admin_password"], CHROME)
    for _ in range(3):
        assert _login(org["admin_email"], "wrong-password", IPHONE).status_code == 401
    _queued()
    assert _login(org["admin_email"], org["admin_password"], IPHONE).status_code == 200
    assert len(_queued()) == 1, "the iPhone was never a successful device before now"


def test_login_does_not_wait_on_the_mail_provider(make_org, monkeypatch):
    """THE POINT OF §3. The request path must only enqueue. If send_email is
    reachable from a login, a hung provider hangs sign-in for everybody."""
    org = make_org()
    _login(org["admin_email"], org["admin_password"], CHROME)

    def _explode(**kw):
        raise AssertionError("send_email was called inside the login request path")

    monkeypatch.setattr(un.email_mod, "send_email", _explode)
    assert _login(org["admin_email"], org["admin_password"], IPHONE).status_code == 200
    assert len(_queued()) == 1


def test_the_drain_sends_it_and_the_body_is_content_blind(make_org, monkeypatch):
    org = make_org()
    _login(org["admin_email"], org["admin_password"], CHROME)
    _login(org["admin_email"], org["admin_password"], IPHONE)

    sent = []
    monkeypatch.setattr(un.email_mod, "send_email",
                        lambda **kw: (sent.append(kw), True)[1])
    from app.db import SessionLocal
    with SessionLocal() as db:
        assert un.send_new_device_alerts(db) == 1
    assert len(sent) == 1
    msg = sent[0]
    assert msg["to"] == org["admin_email"]
    body = msg["html"] + (msg["text"] or "")
    assert "iPhone" in body                       # the device is described
    assert "not available" in body                # location is honestly absent
    for secret in ("password_hash", "token_hash", "key_hash", "_key_enc"):
        assert secret not in body

    with SessionLocal() as db:
        assert un.send_new_device_alerts(db) == 0, "a sent marker must not re-send"


def test_the_ops_kill_switch_stops_the_enqueue(make_org, monkeypatch):
    """Gate the STAGING, not just the sweep — otherwise markers pile up for a
    mailer that is switched off (the breach-queue lesson)."""
    org = make_org()
    _login(org["admin_email"], org["admin_password"], CHROME)
    s = un.get_settings()
    monkeypatch.setattr(s, "user_notifications_enabled", False)
    _login(org["admin_email"], org["admin_password"], IPHONE)
    assert _queued() == []


@pytest.mark.parametrize("ua,want", [
    (CHROME, "Chrome on Windows"),
    (IPHONE, "Safari on iPhone"),
    ("", "an unrecognised device"),
    ("curl/8.4.0", "curl/8.4.0"),
])
def test_device_descriptions_never_invent(ua, want):
    assert un.describe_device(ua) == want


def test_a_failing_new_device_check_is_logged_and_the_sign_in_still_succeeds(make_org, monkeypatch, caplog):
    """#391 · `_record_login_and_alert` swallows any failure of the new-device
    question so a sign-in never fails because the alert path did — right — but
    it said nothing: #361's first `ip_class` raised on every IPv4 client and
    alerts were silently off for all of them. The swallow now logs the
    traceback. Both halves pinned: the login is 200, and the record exists."""
    import logging
    from app import login_history

    def _boom(*a, **k):
        raise RuntimeError("planted: the fingerprint path is broken")
    monkeypatch.setattr(login_history, "is_new_device", _boom)
    org = make_org()
    with caplog.at_level(logging.ERROR, logger="foxy.auth_human"):
        r = _login(org["admin_email"], org["admin_password"], CHROME)
    assert r.status_code == 200, "a broken alert path must never fail a sign-in"
    assert _queued() == []
    hits = [rec for rec in caplog.records
            if rec.name == "foxy.auth_human" and "new-device check failed" in rec.getMessage()]
    assert hits, "the swallow said nothing: %r" % [rec.getMessage() for rec in caplog.records]
    assert hits[0].exc_info and "planted: the fingerprint path is broken" in str(hits[0].exc_info[1])
