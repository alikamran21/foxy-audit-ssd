"""#439 (IR-18) · the sign-in log keeps a keyed hash and a coarse class, never the plain IP or user agent.

`login_events` held `ip` and `user_agent` in plaintext for 30 days, for people who need not be customers at
all (a failed sign-in on an unknown email is recorded too). Since migration 0084 a sign-in stores:

  * `ip_hash` / `ua_hash` — `auth.hash_key` (HMAC-SHA256 under the server pepper), the same function
    `traffic_events` uses, so the offender list can still group repeat attempts from one address;
  * `ip_class` — the /24 (IPv4) or /48 (IPv6) the address sits in (`login_history.ip_class`);
  * `ua_family` — browser + OS with no versions, in the dashboard's own words ("Chrome on Windows");

and leaves `ip` and `user_agent` NULL. Every reader keeps its `ip` / `user_agent` fields (so the dashboard,
the admin console and the desktop need no edit) — filled with the class and the family — and gains explicit
`ip_class` / `ua_family`. #443 · 0094 dropped the plain columns, once every
deployment had converted the rows it held from before 0084 (`hash_login_events --check` exited 0 everywhere, 2026-10-24).

Test addresses come from the documentation ranges only (RFC 5737 192.0.2.0/24, RFC 3849 2001:db8::/32).
"""

from __future__ import annotations

import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import event, text

from app.auth import hash_key
from app.db import SessionLocal, engine
from app.login_history import coarse_fields

IP_A = "192.0.2.10"
IP_B = "192.0.2.99"                  # the same /24 as IP_A, a different address
IP_V6 = "2001:db8:1::5"
CHROME_WIN = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
              "(KHTML, like Gecko) Chrome/128.0.0.0 Safari/537.36")
FIREFOX_LINUX = "Mozilla/5.0 (X11; Linux x86_64; rv:130.0) Gecko/20100101 Firefox/130.0"
RAW_TOKENS = (IP_A, IP_B, IP_V6, "Chrome/128", "Firefox/130", "Win64", "X11")


def _rows(where: str = "TRUE", **params):
    with engine.begin() as conn:                         # the superuser: raw SQL, past every model
        return conn.execute(text(f"SELECT email, ip_hash, ua_hash, ip_class, ua_family, "
                                 f"success FROM login_events WHERE {where} ORDER BY created_at"),
                            params).mappings().all()


def _sign_in(client, email, password, *, ip=None, ua=None):
    headers = {}
    if ip is not None:
        headers["x-forwarded-for"] = ip
    if ua is not None:
        headers["user-agent"] = ua
    return client.post("/v1/auth/login", json={"email": email, "password": password}, headers=headers)


def _hashed_rows(ip: str, n: int, *, email: str = "someone@nowhere.invalid"):
    """`n` failed sign-ins from `ip` exactly as the writer stores them since 0084 (`coarse_fields`): the hashes,
    the class and the family, no plain value. Spaced a minute apart, so no two share a timestamp."""
    now = datetime.now(timezone.utc)
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO login_events (id, email, success, ip_hash, ua_hash, ip_class, ua_family, created_at) "
            "VALUES (:id, :email, FALSE, :ip_hash, :ua_hash, :ip_class, :ua_family, :at)"),
            [{"id": uuid.uuid4(), "email": email, **coarse_fields(ip, CHROME_WIN),
              "at": now - timedelta(minutes=60 + i)} for i in range(n)])


@contextmanager
def _rows_fetched_by_the_hashed_groups():
    """What the database RETURNED for every statement that groups by `ip_hash`, measured at the cursor: rows
    fetched into this process, not rows shown."""
    fetched = []

    def count(conn, cursor, statement, parameters, context, executemany):
        if "GROUP BY login_events.ip_hash" in statement:
            fetched.append(cursor.rowcount)

    event.listen(engine, "after_cursor_execute", count)
    try:
        yield fetched
    finally:
        event.remove(engine, "after_cursor_execute", count)


def _assert_no_raw(blob: str, what: str):
    for token in RAW_TOKENS:
        assert token not in blob, f"{what} carries the plain value {token!r}"


# ── the writer ──────────────────────────────────────────────────────────────────────────────────────────
def test_a_sign_in_stores_hashes_and_classes_and_no_plain_column_is_left(make_org, client):
    org = make_org()
    assert _sign_in(client, org["admin_email"], org["admin_password"], ip=IP_A, ua=CHROME_WIN).status_code == 200
    _sign_in(client, org["admin_email"], "wrong-on-purpose", ip=IP_V6, ua=FIREFOX_LINUX)

    rows = _rows("email = :e", e=org["admin_email"])
    ok = next(r for r in rows if r["success"])
    bad = next(r for r in rows if not r["success"])
    with engine.begin() as conn:
        columns = set(conn.execute(text("SELECT column_name FROM information_schema.columns "
                                        "WHERE table_name = 'login_events'")).scalars())
    assert not {"ip", "user_agent"} & columns, "#443 · a plain column is back on login_events"
    assert ok["ip_hash"] == hash_key(IP_A) and ok["ua_hash"] == hash_key(CHROME_WIN)
    assert ok["ip_class"] == "192.0.2.0/24" and ok["ua_family"] == "Chrome on Windows"
    assert bad["ip_hash"] == hash_key(IP_V6) and bad["ip_class"] == "2001:db8:1::/48"
    assert bad["ua_family"] == "Firefox on Linux"


def test_a_sign_in_with_no_address_and_no_user_agent_stores_nulls(make_org):
    """The None branch: nothing to hash, nothing to class — every column stays NULL."""
    from app import login_history

    org = make_org()

    class _Req:
        headers = {}
        client = None

    db = SessionLocal()
    try:
        login_history.record(db, _Req(), org["admin_email"], False)
    finally:
        db.close()
    (row,) = _rows("email = :e", e=org["admin_email"])
    assert all(row[k] is None for k in ("ip_hash", "ua_hash", "ip_class", "ua_family")), dict(row)


@pytest.mark.parametrize("ua,family", [
    (CHROME_WIN, "Chrome on Windows"),
    (FIREFOX_LINUX, "Firefox on Linux"),
    ("Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 Version/17.5 Mobile/15E148 "
     "Safari/604.1", "Safari on iPhone"),
    ("Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/128.0 Safari/537.36 Edg/128.0.2739.42",
     "Edge on Windows"),
    ("curl/8.4.0", "unknown device"),
    ("", None),
    (None, None),
])
def test_the_family_is_browser_and_os_in_the_dashboards_words_and_never_a_version(ua, family):
    from app import login_history

    got = login_history.ua_family(ua)
    assert got == family
    assert got is None or not any(ch.isdigit() for ch in got), "a version leaked into the family"


# ── the five readers ────────────────────────────────────────────────────────────────────────────────────
def _history_item_ok(item, ip_class, family):
    assert item["ip"] == ip_class and item["ip_class"] == ip_class, item
    assert item["user_agent"] == family and item["ua_family"] == family, item


def test_login_history_and_me_return_the_class_and_family_in_the_old_fields(make_org, client, login):
    org = make_org()
    _sign_in(client, org["admin_email"], org["admin_password"], ip=IP_A, ua=CHROME_WIN)
    c = login(org["admin_email"], org["admin_password"])
    for path in ("/v1/auth/login-history", "/v1/auth/login-history/me"):
        r = c.get(path)
        assert r.status_code == 200
        _assert_no_raw(r.text, path)
        item = next(e for e in r.json() if e["ip_class"] == "192.0.2.0/24")
        _history_item_ok(item, "192.0.2.0/24", "Chrome on Windows")


def test_login_history_returns_none_where_nothing_was_recorded(make_org, login):
    """The None branch through a reader: the dashboard then says "no IP recorded" / "unknown device"."""
    org = make_org()
    c = login(org["admin_email"], org["admin_password"])
    with engine.begin() as conn:
        conn.execute(text("UPDATE login_events SET ip_hash = NULL, ua_hash = NULL, ip_class = NULL, "
                          "ua_family = NULL"))
    for item in c.get("/v1/auth/login-history/me").json():
        assert item["ip"] is None and item["user_agent"] is None, item
        assert item["ip_class"] is None and item["ua_family"] is None, item


def test_admin_recent_attempts_show_the_class_and_family(make_org, client, make_staff, staff_login):
    org = make_org()
    _sign_in(client, org["admin_email"], "wrong-on-purpose", ip=IP_A, ua=CHROME_WIN)
    s = make_staff()
    c = staff_login(s["email"], s["password"])
    r = c.get("/admin/v1/security/logins?days=7")
    assert r.status_code == 200
    _assert_no_raw(r.text, "/admin/v1/security/logins")
    recent = [x for x in r.json()["recent"] if x["email"] == org["admin_email"]]
    assert recent, r.json()["recent"]
    x = recent[0]
    assert x["ip"] == x["ip_class"] == "192.0.2.0/24", x
    assert x["user_agent"] == x["ua_family"] == "Chrome on Windows", x


def test_the_offender_list_groups_by_address_and_shows_only_the_class(make_org, client, make_staff, staff_login):
    """Two failures from one address are ONE offender with a count of 2; a third address in the same /24 is a
    SEPARATE offender. Both are labelled by the class — staff see a brute-force range, not a person's
    address."""
    org = make_org()
    for ip in (IP_A, IP_A, IP_B):
        _sign_in(client, org["admin_email"], "wrong-on-purpose", ip=ip, ua=CHROME_WIN)
    s = make_staff()
    c = staff_login(s["email"], s["password"])
    r = c.get("/admin/v1/security/logins?days=7")
    _assert_no_raw(r.text, "/admin/v1/security/logins")
    offenders = [o for o in r.json()["top_offenders"] if o["ip_class"] == "192.0.2.0/24"]
    assert sorted(o["failed"] for o in offenders) == [1, 2], offenders
    assert all(o["ip"] == "192.0.2.0/24" and o["last_at"] for o in offenders), offenders


def test_the_offender_list_fetches_at_most_its_limit_of_hashed_groups(make_staff, staff_login):
    """Rework 1 (R1). Thirteen addresses, the i-th failing i times, all converted. Before #439 the database
    returned 10 offenders; the first cut of #439 pulled one row per distinct failed address into Python on
    every console load — during a campaign from many addresses, exactly when the card is needed. The hashed
    query now returns at most its limit, and the ten it returns are the right ten."""
    for i in range(1, 14):
        _hashed_rows(f"192.0.2.{i}", i)
    s = make_staff()
    c = staff_login(s["email"], s["password"])
    with _rows_fetched_by_the_hashed_groups() as fetched:
        r = c.get("/admin/v1/security/logins?days=7")
    assert r.status_code == 200, r.text
    assert fetched and sum(fetched) <= 10, f"the hashed group queries returned {fetched} rows"
    assert [o["failed"] for o in r.json()["top_offenders"]] == list(range(13, 3, -1)), r.json()["top_offenders"]


def test_the_export_carries_class_and_family_and_withholds_the_hashes(make_org, client, login):
    org = make_org(access="demo")
    _sign_in(client, org["admin_email"], "wrong-on-purpose", ip=IP_A, ua=CHROME_WIN)
    c = login(org["admin_email"], org["admin_password"])
    raw = c.get("/v1/account/export").content.decode()
    _assert_no_raw(raw, "the account export")
    for value in (hash_key(IP_A), hash_key(CHROME_WIN)):
        assert value not in raw, "a sign-in hash reached the export"
    import json
    bundle = json.loads(raw)
    events = bundle["login_events"]
    failed = next(e for e in events if not e["success"])
    assert failed["ip"] == failed["ip_class"] == "192.0.2.0/24", failed
    assert failed["user_agent"] == failed["ua_family"] == "Chrome on Windows", failed
    assert not {"ip_hash", "ua_hash"} & set(failed), failed
    assert any(w["section"] == "login_events" for w in bundle["export_scope"]["withheld_fields"]), (
        "login_events withholds two columns and the manifest does not say so")


# ── #444 · top_networks: the offender chart's bars, one per network ───────────────────────────────────────────

@contextmanager
def _rows_fetched_by_the_network_groups():
    """What the database RETURNED for every statement that groups by `ip_class`."""
    fetched = []

    def count(conn, cursor, statement, parameters, context, executemany):
        if "GROUP BY login_events.ip_class" in statement:
            fetched.append(cursor.rowcount)
    event.listen(engine, "after_cursor_execute", count)
    try:
        yield fetched
    finally:
        event.remove(engine, "after_cursor_execute", count)


def test_444_a_network_is_one_bar_however_many_of_its_addresses_failed(make_org, client, make_staff, staff_login):
    """Two failures from one address and one from another in the same /24 are ONE network: three failures,
    two addresses. top_offenders still lists the two addresses apart (#439, D1)."""
    org = make_org()
    for ip in (IP_A, IP_A, IP_B):
        _sign_in(client, org["admin_email"], "wrong-on-purpose", ip=ip, ua=CHROME_WIN)
    s = make_staff()
    c = staff_login(s["email"], s["password"])
    r = c.get("/admin/v1/security/logins?days=7")
    assert r.status_code == 200, r.text
    _assert_no_raw(r.text, "/admin/v1/security/logins")
    nets = [x for x in r.json()["top_networks"] if x["network"] == "192.0.2.0/24"]
    assert len(nets) == 1, nets
    assert nets[0]["failed"] == 3 and nets[0]["addresses"] == 2 and nets[0]["last_at"], nets
    assert set(nets[0]) == {"network", "addresses", "failed", "last_at"}, "a network carries more than it should"
    assert sorted(o["failed"] for o in r.json()["top_offenders"] if o["ip_class"] == "192.0.2.0/24") == [1, 2]

