"""#398 · the new-device sign-in alert reaches the worker through the database.

`enqueue_new_device_alert` and `enqueue_staff_device_alert` put the alert on a
process-local `queue.Queue` inside the API container; the only drain ran in
`user_notifications_loop`, which `worker.py` starts and `main.py` never does.
Every compose file runs those as two containers, so in production the queue
filled in a process that never read it and the "New sign-in" e-mail — the
control #361 protects — was never sent. The tests passed because the test
process was both API and worker.

Now the sign-in stages a durable marker row (`notifications` for customers,
`staff_notifications` for staff — staff have no org, and `notifications.org_id`
is NOT NULL), `target_type` `email_pending` → `email_sent`, `target_id` the
session it is about, and the worker's sweep sends and flips it. The IP and
browser come from that session row at send time, so the org-wide in-app list
never carries one member's IP to the others.

    DATABASE_URL=postgresql+psycopg://foxy:foxy@localhost:5433/foxy_pytest_exa \\
        python -m pytest tests/integration/test_new_device_alert_durable.py -q
"""
from __future__ import annotations

import threading
from datetime import timezone

from edge_helpers import edge_client  # L46 · #485 · the header reaches the app through uvicorn's rule, as nginx's does
from sqlalchemy import text

from app import user_notifications as un
from app.db import SessionLocal, engine
from app.main import app

CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")
IPHONE = ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 "
          "(KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1")
HOME_IP = "203.0.113.42"
OTHER_IP = "198.51.100.9"


def _login(email, pw, ua, ip=HOME_IP):
    return edge_client(app).post("/v1/auth/login", json={"email": email, "password": pw},
                                headers={"user-agent": ua, "x-forwarded-for": ip})


def _staff_login(email, pw, ua, ip=HOME_IP):
    return edge_client(app).post("/admin/v1/auth/login", json={"email": email, "password": pw},
                                headers={"user-agent": ua, "x-forwarded-for": ip})


def _markers(table: str, kind: str) -> list[dict]:
    with engine.begin() as conn:
        return [dict(r) for r in conn.execute(text(
            f"SELECT * FROM {table} WHERE kind = :k ORDER BY created_at"), {"k": kind}).mappings()]


def _explode(**kw):
    raise AssertionError("send_email was reached from the API process: %r" % kw.get("subject"))


# ── guard 1 · the API process alone stages the marker and sends nothing ──────

def test_a_new_device_login_in_the_api_process_alone_stages_a_marker_and_sends_nothing(make_org, monkeypatch):
    """The two-container deployment, in one process: no notifications thread is
    running (the worker starts it; this process is the API), the mailer is
    unreachable, and the login still leaves a durable row the worker can read."""
    assert not any(t.name == "foxy-user-notifications" for t in threading.enumerate())
    assert not hasattr(un, "_DEVICE_QUEUE"), "the process-local queue is gone (#398)"
    monkeypatch.setattr(un.email_mod, "send_email", _explode)
    org = make_org()
    assert _login(org["admin_email"], org["admin_password"], CHROME).status_code == 200
    assert _markers("notifications", "new_device") == []
    assert _login(org["admin_email"], org["admin_password"], IPHONE, OTHER_IP).status_code == 200

    rows = _markers("notifications", "new_device")
    assert len(rows) == 1
    row = rows[0]
    assert row["target_type"] == "email_pending"
    with engine.begin() as conn:
        user_id, = conn.execute(text("SELECT id FROM users WHERE email = :e"),
                                {"e": org["admin_email"]}).one()
        session = conn.execute(text(
            "SELECT ip, user_agent FROM user_sessions WHERE id = CAST(:i AS uuid)"),
            {"i": row["target_id"]}).mappings().one()
    assert row["user_id"] == user_id, "the marker names the user it is about"
    assert (session["ip"], session["user_agent"]) == (OTHER_IP, IPHONE), \
        "target_id is the session the alert is about — the IP and browser live there"
    # Content-blind and member-blind: the org-wide row carries no IP, no browser,
    # no session token — only what any member may know.
    assert OTHER_IP not in (row["title"] + (row["body"] or ""))
    assert "iPhone" not in (row["title"] + (row["body"] or ""))


def test_a_new_staff_device_login_in_the_api_process_alone_stages_a_marker_and_sends_nothing(make_staff, monkeypatch):
    assert not hasattr(un, "_STAFF_DEVICE_QUEUE"), "the process-local queue is gone (#398)"
    monkeypatch.setattr(un.email_mod, "send_email", _explode)
    s = make_staff(role="operator")
    assert _staff_login(s["email"], s["password"], CHROME).status_code == 200
    assert _markers("staff_notifications", "staff_new_device") == []
    assert _staff_login(s["email"], s["password"], IPHONE, OTHER_IP).status_code == 200

    rows = _markers("staff_notifications", "staff_new_device")
    assert len(rows) == 1
    row = rows[0]
    assert row["target_type"] == "email_pending"
    with engine.begin() as conn:
        staff_id, = conn.execute(text("SELECT id FROM staff_users WHERE email = :e"),
                                 {"e": s["email"]}).one()
        session = conn.execute(text(
            "SELECT ip, user_agent FROM staff_sessions WHERE id = CAST(:i AS uuid)"),
            {"i": row["target_id"]}).mappings().one()
    assert row["staff_user_id"] == staff_id
    assert (session["ip"], session["user_agent"]) == (OTHER_IP, IPHONE)
    assert OTHER_IP not in (row["title"] + (row["body"] or ""))


# ── guard 2 · the worker sweep sends exactly one e-mail per marker and flips it ──

def test_the_worker_sweep_sends_exactly_one_email_per_marker_and_flips_it(make_org, monkeypatch):
    org = make_org()
    _login(org["admin_email"], org["admin_password"], CHROME)
    _login(org["admin_email"], org["admin_password"], IPHONE, OTHER_IP)
    assert [r["target_type"] for r in _markers("notifications", "new_device")] == ["email_pending"]

    sent = []
    monkeypatch.setattr(un.email_mod, "send_email", lambda **kw: (sent.append(kw), True)[1])
    with SessionLocal() as db:                  # the worker's own session, a different one
        assert un.send_new_device_alerts(db) == 1
    assert len(sent) == 1
    msg = sent[0]
    assert msg["to"] == org["admin_email"]
    assert msg["subject"] == "New sign-in to your Foxy Audit account"
    body = msg["html"] + (msg["text"] or "")
    assert "iPhone" in body, "the browser the alert carried"
    assert OTHER_IP in body, "the IP the alert carried"
    assert "not available" in body               # location is honestly absent
    for secret in ("password_hash", "token_hash", "key_hash", "_key_enc"):
        assert secret not in body
    marker, = _markers("notifications", "new_device")
    # `created_at` comes back in the SESSION's zone (this cluster is Asia/Karachi,
    # #123); the e-mail labels the hour "UTC", so it must be converted first.
    assert marker["created_at"].astimezone(timezone.utc).strftime("%d %b %Y at %H:%M UTC") in body
    assert marker["target_type"] == "email_sent"

    with SessionLocal() as db:
        assert un.send_new_device_alerts(db) == 0, "a flipped marker is never sent again"
    assert len(sent) == 1


def test_the_worker_sweep_sends_exactly_one_staff_email_per_marker_and_flips_it(make_staff, monkeypatch):
    s = make_staff(role="operator")
    _staff_login(s["email"], s["password"], CHROME)
    _staff_login(s["email"], s["password"], IPHONE, OTHER_IP)

    sent = []
    monkeypatch.setattr(un.email_mod, "send_email", lambda **kw: (sent.append(kw), True)[1])
    with SessionLocal() as db:
        assert un.send_staff_device_alerts(db) == 1
    assert len(sent) == 1
    msg = sent[0]
    assert msg["to"] == s["email"]
    assert msg["subject"] == "New sign-in to your Foxy Audit staff account"
    body = msg["html"] + (msg["text"] or "")
    assert "iPhone" in body and OTHER_IP in body
    for secret in ("password_hash", "token_hash", "key_hash", "_key_enc"):
        assert secret not in body
    marker, = _markers("staff_notifications", "staff_new_device")
    assert marker["created_at"].astimezone(timezone.utc).strftime("%d %b %Y at %H:%M UTC") in body
    assert marker["target_type"] == "email_sent"

    with SessionLocal() as db:
        assert un.send_staff_device_alerts(db) == 0
    assert len(sent) == 1


def test_a_failed_send_flips_the_marker_and_is_not_retried_forever(make_org, monkeypatch):
    """The old queue consumed a failed item; the marker keeps that: one attempt,
    then `email_failed`, said in the log — never a row the 5-second tick
    re-sends until the end of time."""
    org = make_org()
    _login(org["admin_email"], org["admin_password"], CHROME)
    _login(org["admin_email"], org["admin_password"], IPHONE, OTHER_IP)

    def _down(**kw):
        raise RuntimeError("mail provider is down")
    monkeypatch.setattr(un.email_mod, "send_email", _down)
    with SessionLocal() as db:
        assert un.send_new_device_alerts(db) == 0
    assert [r["target_type"] for r in _markers("notifications", "new_device")] == ["email_failed"]

    calls = []
    monkeypatch.setattr(un.email_mod, "send_email", lambda **kw: (calls.append(kw), True)[1])
    with SessionLocal() as db:
        assert un.send_new_device_alerts(db) == 0
    assert calls == [], "a failed marker is consumed, not left to loop forever"


def test_the_sweep_survives_a_revoked_session(make_org, monkeypatch):
    """Between the sign-in and the tick the session may already be gone (the
    user revoked it). The alert is still owed — with the IP and browser
    honestly absent rather than the marker stuck or the sweep crashing."""
    org = make_org()
    _login(org["admin_email"], org["admin_password"], CHROME)
    _login(org["admin_email"], org["admin_password"], IPHONE, OTHER_IP)
    row, = _markers("notifications", "new_device")
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM user_sessions WHERE id = CAST(:i AS uuid)"), {"i": row["target_id"]})

    sent = []
    monkeypatch.setattr(un.email_mod, "send_email", lambda **kw: (sent.append(kw), True)[1])
    with SessionLocal() as db:
        assert un.send_new_device_alerts(db) == 1
    body = sent[0]["html"] + (sent[0]["text"] or "")
    assert "not recorded" in body and "an unrecognised device" in body
    assert [r["target_type"] for r in _markers("notifications", "new_device")] == ["email_sent"]


def test_the_loop_runs_the_sweeps(monkeypatch):
    """The worker's tick calls the two sweeps — the wiring, not the mailer."""
    calls = []
    monkeypatch.setattr(un, "send_new_device_alerts", lambda db, **kw: calls.append("customer") or 0)
    monkeypatch.setattr(un, "send_staff_device_alerts", lambda db, **kw: calls.append("staff") or 0)
    monkeypatch.setattr(un, "drain_breach_alerts", lambda db, **kw: 0)
    monkeypatch.setattr(un, "run_once", lambda db, **kw: None)
    s = un.get_settings()
    monkeypatch.setattr(s, "breach_alert_drain_interval", 1)   # one sleep, which stops the loop
    stopping = {"flag": False}

    def _stop_after_one_tick(*a, **k):
        stopping["flag"] = True
    monkeypatch.setattr(un.time, "sleep", _stop_after_one_tick)
    un.user_notifications_loop(stopping, s)
    assert calls == ["customer", "staff"]


def test_the_pending_probe_is_an_index_touch():
    """0080 · the sweep asks `notifications` for pending per-user markers every
    5 seconds, for the life of the deployment, for a set that is empty almost
    always. Without the partial index that is a sequential scan of every
    tenant's notifications (the b9 review's finding, for the org-wide twin)."""
    with engine.begin() as conn:
        defs = {r[0]: r[1] for r in conn.execute(text(
            "SELECT indexname, indexdef FROM pg_indexes WHERE tablename = 'notifications'"))}
    assert "ix_notifications_email_pending_user" in defs, sorted(defs)
    d = defs["ix_notifications_email_pending_user"]
    assert "(kind, created_at)" in d
    assert "email_pending" in d and "user_id IS NOT NULL" in d
    # A partial index is only usable when the query implies its predicate: the
    # sweep's own SELECT, planned with seq scans discouraged, must pick it.
    sql = str(un._pending_new_device_query(limit=200).compile(
        engine, compile_kwargs={"literal_binds": True}))
    with engine.begin() as conn:
        conn.execute(text("SET LOCAL enable_seqscan = off"))
        plan = " | ".join(r[0] for r in conn.execute(text("EXPLAIN " + sql)))
    assert "ix_notifications_email_pending_user" in plan, plan
