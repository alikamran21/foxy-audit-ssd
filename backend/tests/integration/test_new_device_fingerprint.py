"""#361 · the new-device fingerprint with its own lifetime.

`is_new_device` answered from `login_events`, which #358 purges at 30 days, so
a single-device customer returning after a month got NO "New sign-in" email —
attacker or not. Measured at ad68d56 before this change, through the real
`POST /v1/auth/login`: establish a device, purge login_events, sign in from a
different browser → 0 alerts. The same walk is test 2 below, now 1.

Owner decision 2026-09-20 (option A): `known_devices`, a peppered sha256 of
UA-family + IP-class (/24 v4, /48 v6), no raw IP or user-agent, 12 months from
last seen, one table for customers and staff. Every test here drives the
shipped login routes and reads the table back through SQL.

    DATABASE_URL=postgresql+psycopg://foxy:foxy@localhost:5433/foxy_pytest_exa \\
        python -m pytest tests/integration/test_new_device_fingerprint.py -q
"""
from __future__ import annotations

import logging
import re

import pytest
from edge_helpers import edge_client  # L46 · #485 · the header reaches the app through uvicorn's rule, as nginx's does
from sqlalchemy import text

from app import login_history, usage
from app import user_notifications as un
from app.config import Settings, get_settings
from app.db import SessionLocal, engine
from app.main import app

CHROME = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
          "(KHTML, like Gecko) Chrome/126.0 Safari/537.36")
IPHONE = ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 "
          "(KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1")
HOME_IP = "203.0.113.42"
HOME_IP_SAME_CLASS = "203.0.113.200"   # same /24
OTHER_IP = "198.51.100.9"


STAFF = "staff"   # `_queued(STAFF)` — the staff markers; the default is the customer ones


def _queued(which: str = "customer") -> list[dict]:
    """The alerts the sign-in STAGED for the worker (#398): the pending marker
    rows (customer `notifications` / staff `staff_notifications`), joined to
    the session each names, in the shape the old queue item had. Consumes them."""
    table, kind, who, sessions, fk = (
        ("staff_notifications", "staff_new_device", "staff_users", "staff_sessions", "staff_user_id")
        if which == STAFF else
        ("notifications", "new_device", "users", "user_sessions", "user_id"))
    with engine.begin() as conn:
        rows = [dict(r) for r in conn.execute(text(
            f"SELECT n.id, u.email, s.ip, s.user_agent, n.target_id AS session_id "
            f"FROM {table} n JOIN {who} u ON u.id = n.{fk} "
            f"LEFT JOIN {sessions} s ON s.id = CAST(n.target_id AS uuid) "
            f"WHERE n.kind = '{kind}' AND n.target_type = 'email_pending' "
            f"ORDER BY n.created_at")).mappings()]
        conn.execute(text(f"DELETE FROM {table} WHERE kind = '{kind}'"))
    return rows


def _login(email, pw, ua, ip=HOME_IP):
    return edge_client(app).post(
        "/v1/auth/login", json={"email": email, "password": pw},
        headers={"user-agent": ua, "x-forwarded-for": ip})


def _staff_login(email, pw, ua, ip=HOME_IP):
    return edge_client(app).post(
        "/admin/v1/auth/login", json={"email": email, "password": pw},
        headers={"user-agent": ua, "x-forwarded-for": ip})


def _purge_login_events() -> int:
    """The #358 purge with a zero-day window — everything goes, as it would
    after 30 quiet days."""
    db = SessionLocal()
    try:
        return usage.purge_login_events(db, 0)
    finally:
        db.close()


def _rows(where: str, **params) -> list[dict]:
    with engine.begin() as conn:
        return [dict(r) for r in conn.execute(text(
            "SELECT id, org_id, user_id, staff_user_id, fingerprint, first_seen, last_seen "
            f"FROM known_devices WHERE {where}"), params).mappings().all()]


# ── 1 · the returning single-device user is not alerted ─────────────────────

def test_a_returning_single_device_user_after_the_purge_is_not_alerted(make_org):
    org = make_org()
    assert _login(org["admin_email"], org["admin_password"], CHROME).status_code == 200
    assert _queued() == []
    assert _purge_login_events() >= 1
    assert _login(org["admin_email"], org["admin_password"], CHROME).status_code == 200
    assert _queued() == [], "the same browser on the same network is not a new device"
    rows = _rows("user_id = (SELECT id FROM users WHERE email = :e)", e=org["admin_email"])
    assert len(rows) == 1, "a matching sign-in bumps last_seen, it does not add a row"
    assert rows[0]["last_seen"] >= rows[0]["first_seen"]


# ── 2 · the #361 measurement, now green ──────────────────────────────────────

def test_a_new_device_after_the_purge_is_alerted(make_org):
    org = make_org()
    assert _login(org["admin_email"], org["admin_password"], CHROME).status_code == 200
    _purge_login_events()
    assert _login(org["admin_email"], org["admin_password"], IPHONE).status_code == 200
    items = _queued()
    assert len(items) == 1, "measured 0 at ad68d56 — the purge had taken the evidence"
    assert items[0]["user_agent"] == IPHONE
    rows = _rows("user_id = (SELECT id FROM users WHERE email = :e)", e=org["admin_email"])
    assert len(rows) == 2


def test_the_same_browser_on_the_same_network_class_is_the_same_device(make_org):
    """/24, not the address: a DHCP lease change inside one network is not a
    new device; a different network with the same browser is."""
    org = make_org()
    _login(org["admin_email"], org["admin_password"], CHROME, HOME_IP)
    _login(org["admin_email"], org["admin_password"], CHROME, HOME_IP_SAME_CLASS)
    assert _queued() == []
    _login(org["admin_email"], org["admin_password"], CHROME, OTHER_IP)
    assert len(_queued()) == 1


# ── 3 · the row holds no raw IP or UA ────────────────────────────────────────

def test_the_fingerprint_holds_no_raw_ip_or_ua(make_org):
    org = make_org()
    _login(org["admin_email"], org["admin_password"], CHROME, HOME_IP)
    row, = _rows("user_id = (SELECT id FROM users WHERE email = :e)", e=org["admin_email"])
    flat = " ".join(str(v) for v in row.values())
    assert HOME_IP not in flat
    assert "203.0.113" not in flat, "not even the class is stored in the clear"
    assert CHROME not in flat and "Mozilla" not in flat and "Chrome" not in flat
    assert re.fullmatch(r"[0-9a-f]{64}", row["fingerprint"]), row["fingerprint"]
    with engine.begin() as conn:
        cols = [r[0] for r in conn.execute(text(
            "SELECT column_name FROM information_schema.columns "
            "WHERE table_name = 'known_devices'")).all()]
    assert not any(c in ("ip", "user_agent", "ua") for c in cols), cols


# ── 4 · peppered ─────────────────────────────────────────────────────────────

def test_the_fingerprint_is_peppered(monkeypatch):
    base = get_settings()
    a = base.model_copy(update={"device_pepper": "pepper-one"})
    b = base.model_copy(update={"device_pepper": "pepper-two"})
    monkeypatch.setattr(login_history, "get_settings", lambda: a)
    fp_a = login_history.device_fingerprint(CHROME, HOME_IP)
    monkeypatch.setattr(login_history, "get_settings", lambda: b)
    fp_b = login_history.device_fingerprint(CHROME, HOME_IP)
    assert fp_a != fp_b, "the same UA and network must not hash to the same value under two peppers"
    # and the fallback: no DEVICE_PEPPER → API_KEY_PEPPER
    c = base.model_copy(update={"device_pepper": "", "api_key_pepper": "pepper-one"})
    monkeypatch.setattr(login_history, "get_settings", lambda: c)
    assert login_history.device_fingerprint(CHROME, HOME_IP) == fp_a


def test_the_pepper_fallback_is_announced_at_startup_by_settings(caplog):
    """Every service builds a Settings, so the warning reaches the log of
    whichever one boots — the worker included, which never fingerprints and
    would never have reached a first-use warning. Silent when DEVICE_PEPPER
    is set."""
    with caplog.at_level(logging.WARNING, logger="foxy.config"):
        Settings(_env_file=None, api_key_pepper="x", device_pepper="")
    assert any("DEVICE_PEPPER is not set" in r.getMessage() for r in caplog.records), caplog.records
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="foxy.config"):
        Settings(_env_file=None, api_key_pepper="x", device_pepper="y")
    assert not any("DEVICE_PEPPER" in r.getMessage() for r in caplog.records)


def test_the_ip_class_is_a_network_never_an_address():
    assert login_history.ip_class("203.0.113.42") == "203.0.113.0/24"
    assert login_history.ip_class("2001:db8:abcd:1234::1") == "2001:db8:abcd::/48"
    # an IPv4 client behind a dual-stack proxy: the IPv4 class, not ::/48
    assert login_history.ip_class("::ffff:203.0.113.42") == "203.0.113.0/24"
    assert login_history.ip_class("::ffff:203.0.113.42") == login_history.ip_class("203.0.113.42")
    assert login_history.ip_class("not-an-ip") == ""
    assert login_history.ip_class(None) == ""


# ── 5 · the purge at twelve months ───────────────────────────────────────────

def test_known_devices_purge_at_twelve_months(make_org):
    org = make_org()
    _login(org["admin_email"], org["admin_password"], CHROME)
    _login(org["admin_email"], org["admin_password"], IPHONE)
    rows = _rows("user_id = (SELECT id FROM users WHERE email = :e)", e=org["admin_email"])
    old, kept = rows
    with engine.begin() as conn:
        conn.execute(text("UPDATE known_devices SET last_seen = now() - interval '366 days' WHERE id = :i"),
                     {"i": old["id"]})
        conn.execute(text("UPDATE known_devices SET last_seen = now() - interval '364 days' WHERE id = :i"),
                     {"i": kept["id"]})
    db = SessionLocal()
    try:
        assert get_settings().known_devices_retention_days == 365
        assert login_history.KNOWN_DEVICE_DAYS == get_settings().known_devices_retention_days, (
            "the answer's window and the purge's window must be the same number")
        removed = usage.purge_known_devices(db, get_settings().known_devices_retention_days)
    finally:
        db.close()
    left = {r["id"] for r in _rows("user_id = (SELECT id FROM users WHERE email = :e)",
                                   e=org["admin_email"])}
    assert old["id"] not in left and kept["id"] in left, (removed, left)


def test_run_once_purges_known_devices(monkeypatch):
    """Wired into the maintenance pass, unconditionally, like purge_login_events."""
    called = {}
    monkeypatch.setattr(usage, "purge_known_devices",
                        lambda db, days: called.setdefault("days", days) or 0)
    for name in ("rollup_recent", "maintain_partitions", "purge_admin_actions",
                 "purge_login_events", "purge_dead_user_sessions", "purge_staff_sessions",
                 "alert_on_grading_failures"):
        monkeypatch.setattr(usage, name, lambda *a, **k: 0)
    db = SessionLocal()
    try:
        usage.run_once(db, get_settings())
    finally:
        db.close()
    assert called == {"days": 365}


# ── 6 · the first-ever sign-in is still not a new device ─────────────────────
# Lives in test_new_device_alert.py, unchanged (12 tests, 8 through the route).


# ── 7 · the staff twins ──────────────────────────────────────────────────────

def _purge_staff_sessions() -> int:
    db = SessionLocal()
    try:
        return usage.purge_staff_sessions(db, 0)
    finally:
        db.close()


def test_a_returning_single_device_staff_user_after_the_purge_is_not_alerted(make_staff):
    staff = make_staff()
    assert _staff_login(staff["email"], staff["password"], CHROME).status_code == 200
    assert _queued(STAFF) == []
    assert _purge_staff_sessions() >= 1
    assert _staff_login(staff["email"], staff["password"], CHROME).status_code == 200
    assert _queued(STAFF) == []


def test_a_new_staff_device_after_the_purge_is_alerted(make_staff):
    staff = make_staff()
    _staff_login(staff["email"], staff["password"], CHROME)
    _purge_staff_sessions()
    assert _staff_login(staff["email"], staff["password"], IPHONE).status_code == 200
    assert len(_queued(STAFF)) == 1
    rows = _rows("staff_user_id = (SELECT id FROM staff_users WHERE email = :e)", e=staff["email"])
    assert len(rows) == 2 and all(r["org_id"] is None and r["user_id"] is None for r in rows)


def test_a_staff_user_who_predates_the_table_is_answered_from_staff_sessions_once(make_staff):
    """The fallback for rows that predate 0077: a staff user with sessions but
    no fingerprint is judged by `staff_sessions` on the first sign-in after the
    migration — a strange browser alerts, a familiar one does not — and from
    then on `known_devices` answers. Drop after 2027-09-21."""
    staff = make_staff()
    _staff_login(staff["email"], staff["password"], CHROME)
    _queued(STAFF)
    with engine.begin() as conn:                 # simulate a pre-0077 user: sessions, no fingerprint
        conn.execute(text("DELETE FROM known_devices WHERE staff_user_id = "
                          "(SELECT id FROM staff_users WHERE email = :e)"), {"e": staff["email"]})
    assert _staff_login(staff["email"], staff["password"], IPHONE).status_code == 200
    assert len(_queued(STAFF)) == 1, "a strange browser is still caught by the old answer"
    rows = _rows("staff_user_id = (SELECT id FROM staff_users WHERE email = :e)", e=staff["email"])
    assert len(rows) == 1, "the fallback stores this sign-in's fingerprint"
    _staff_login(staff["email"], staff["password"], IPHONE)
    assert _queued(STAFF) == [], "from now on the table answers"


# ── the read-side window is the plan's, not the purge's ──────────────────────

def _age(row_id, days: int) -> None:
    with engine.begin() as conn:
        conn.execute(text("UPDATE known_devices SET last_seen = now() - make_interval(days => :d) WHERE id = :i"),
                     {"d": days, "i": row_id})


def test_a_row_older_than_the_window_does_not_count_as_known_even_before_the_purge(make_org):
    """`known = rows with last_seen >= now - 12 months` (the plan), whatever the
    purge has reached. MAIN's review widened the window 100x and 11 still
    passed; these two pin it from both sides.

    Side one: the only device is 366 days old and the purge has not run — the
    account reads as first-ever (the plan's stated edge): no alert, a fresh
    row for the new device, the stale row left for the purge."""
    org = make_org()
    _login(org["admin_email"], org["admin_password"], CHROME)
    old, = _rows("user_id = (SELECT id FROM users WHERE email = :e)", e=org["admin_email"])
    _age(old["id"], 366)
    assert _login(org["admin_email"], org["admin_password"], IPHONE).status_code == 200
    assert _queued() == [], "a device older than the window is not a known device"
    rows = _rows("user_id = (SELECT id FROM users WHERE email = :e)", e=org["admin_email"])
    assert len(rows) == 2


def test_a_stale_row_for_the_signing_in_device_does_not_suppress_the_alert(make_org):
    """Side two, the one a too-wide window gets WRONG: a fresh known device
    plus a 366-day-old row for the device now signing in. With the window that
    old row is invisible, so this is a new device beside a known one — alert.
    A 100x window would match the stale row and stay silent."""
    org = make_org()
    _login(org["admin_email"], org["admin_password"], IPHONE)      # the device, long ago
    stale, = _rows("user_id = (SELECT id FROM users WHERE email = :e)", e=org["admin_email"])
    _age(stale["id"], 366)
    _login(org["admin_email"], org["admin_password"], CHROME)      # today's known device
    _queued()
    assert _login(org["admin_email"], org["admin_password"], IPHONE).status_code == 200
    assert len(_queued()) == 1, "the stale row rescued a device the window should have forgotten"


# ── one row per (owner, device), even under two overlapping sign-ins ────────

def test_two_sign_ins_from_one_new_device_cannot_make_two_rows(make_org):
    """`_answer` is read-then-insert; the partial unique indexes of 0077 and the
    ON CONFLICT upsert make the second insert a `last_seen` bump. Driven at the
    insert, where the race lands, and at the constraint itself."""
    org = make_org()
    _login(org["admin_email"], org["admin_password"], CHROME)
    row, = _rows("user_id = (SELECT id FROM users WHERE email = :e)", e=org["admin_email"])
    db = SessionLocal()
    try:
        from datetime import datetime, timedelta, timezone
        later = datetime.now(timezone.utc) + timedelta(seconds=5)
        login_history._upsert(db, row["fingerprint"], later,
                              user_id=row["user_id"], org_id=row["org_id"])
    finally:
        db.close()
    rows = _rows("user_id = (SELECT id FROM users WHERE email = :e)", e=org["admin_email"])
    assert len(rows) == 1 and rows[0]["last_seen"] > row["last_seen"]
    import sqlalchemy.exc
    with pytest.raises(sqlalchemy.exc.IntegrityError):
        with engine.begin() as conn:
            conn.execute(text("INSERT INTO known_devices (id, org_id, user_id, fingerprint) "
                              "VALUES (gen_random_uuid(), :o, :u, :f)"),
                         {"o": row["org_id"], "u": row["user_id"], "f": row["fingerprint"]})


# ── the customer gets the rows back ─────────────────────────────────────────

def test_the_account_export_carries_the_known_devices(make_org, login):
    """The review of the first cut: excluded with a reason that was false for any
    device not used in the last 30 days (login_events is purged at 30 days).
    Exported instead " + DASH + " email, fingerprint, first/last seen " + DASH + " and the hash is safe
    to hand back: it is keyed with a server secret the subject does not hold."""
    org = make_org(access="demo")
    _login(org["admin_email"], org["admin_password"], CHROME, HOME_IP)
    admin = login(org["admin_email"], org["admin_password"])
    bundle = admin.get("/v1/account/export").json()
    assert "known_devices" in bundle["export_scope"]["included_tables"]
    assert "known_devices" not in {x["table"] for x in bundle["export_scope"]["excluded_tables"]}
    rows = bundle["known_devices"]
    assert len(rows) >= 1
    assert set(rows[0]) == {"email", "fingerprint", "first_seen", "last_seen"}
    assert rows[0]["email"] == org["admin_email"]
    assert re.fullmatch(r"[0-9a-f]{64}", rows[0]["fingerprint"])
    flat = " ".join(str(v) for v in rows[0].values())
    assert HOME_IP not in flat and "Mozilla" not in flat
