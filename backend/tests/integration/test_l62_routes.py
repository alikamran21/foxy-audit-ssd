"""L62 · the two lists beside staff access (f5-live-proof.md, section 8.2, 3 and 4; Amendment 10, 9).

`GET /v1/proof/record-speed`: per UTC day of the last 30 (the caller may ask 1 to 90), every day present, the records,
the median and 95th percentile of `created_at - occurred_at` in whole milliseconds, those stamped later than their
arrival and those with no SDK time (both counted, left out of the percentiles); `foxy doctor`'s test records left out;
today marked as so far. `GET /v1/proof/deletion-receipts`: the workspace's receipts, newest first, paged. Both with
staff access's auth and rate limit, GET-exempt (a locked workspace reads them), and neither on the share link.

Rework 1 (Amendment 11): a receipt names its UTC day, the list is newest day first (1); the speed window's first
day starts at 00:00 UTC whatever the session's time zone (5).
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import insert, text

from app.chain import GENESIS_HASH
from app.db import SessionLocal, engine
from app.models import AuditLog


def _day_noon(days_ago: int) -> datetime:
    d = datetime.now(timezone.utc).date() - timedelta(days=days_ago)
    return datetime(d.year, d.month, d.day, 12, tzinfo=timezone.utc)


def _records(org_id, rows):
    """Rows of (created_at, delay in seconds or None for no SDK time, policy tag). Ledger rows of labels and counts;
    the speed route reads only their times and tags, so the chain fields are placeholders of the right shape."""
    oid = uuid.UUID(str(org_id))
    with engine.connect() as conn:
        start = conn.execute(text("SELECT coalesce(max(seq), 0) FROM audit_logs WHERE org_id = :o"),
                             {"o": oid}).scalar() + 1
    batch = []
    for i, (created, delay, tag) in enumerate(rows):
        h = hashlib.sha256(f"{org_id}-{start + i}".encode()).hexdigest()
        batch.append(dict(org_id=oid, seq=start + i, prompt_hash=h, response_hash=h, token_count=1, policy_tag=tag,
                          prev_hash=GENESIS_HASH, chain_hash=h, created_at=created,
                          occurred_at=None if delay is None else created - timedelta(seconds=delay)))
    db = SessionLocal()
    try:
        db.execute(insert(AuditLog), batch)
        db.commit()
    finally:
        db.close()


def _get(login, org, path, **params):
    c = login(org["admin_email"], org["admin_password"], with_step_up=False)
    return c.get(path, params=params)


def test_record_speed_answers_every_day_with_integer_milliseconds(make_org, login):
    org, other = make_org(access="demo"), make_org(access="demo")
    two = _day_noon(2)
    _records(org["org_id"], [(two, d, "default") for d in (1.0, 2.0, 3.0, 4.0)]
             + [(two, -5.0, "default"), (two, None, "default"), (two, 999.0, "foxy_doctor")])
    _records(other["org_id"], [(two, 500.0, "default")])
    r = _get(login, org, "/v1/proof/record-speed")
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["days"] == 30 and len(d["items"]) == 30, d
    days = [i["day"] for i in d["items"]]
    assert days == sorted(days) and days[-1] == datetime.now(timezone.utc).date().isoformat()
    assert [i["so_far"] for i in d["items"]] == [False] * 29 + [True]
    by = {i["day"]: i for i in d["items"]}
    item = by[two.date().isoformat()]
    assert item == {"day": two.date().isoformat(), "so_far": False, "records": 6, "median_ms": 2500, "p95_ms": 3850,
                    "stamped_after_arrival": 1, "without_client_time": 1}, item
    empty = by[_day_noon(3).date().isoformat()]
    assert empty["records"] == 0 and empty["median_ms"] is None and empty["p95_ms"] is None, empty


def test_record_speed_takes_one_to_ninety_days(make_org, login):
    org = make_org(access="demo")
    assert len(_get(login, org, "/v1/proof/record-speed", days=7).json()["items"]) == 7
    assert len(_get(login, org, "/v1/proof/record-speed", days=90).json()["items"]) == 90
    for bad in (0, 91):
        assert _get(login, org, "/v1/proof/record-speed", days=bad).status_code == 422


def _receipt(org_id, kind, removed, at):
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO deletion_receipts (org_id, kind, day, removed, period_days, cutoff, purged_at) "
                          "VALUES (:o, :k, :d, :n, 30, :c, :t)"),
                     {"o": org_id, "k": kind, "d": at.astimezone(timezone.utc).date(), "n": removed,
                      "c": at - timedelta(days=30), "t": at})


def test_deletion_receipts_are_this_workspaces_newest_first_and_paged(make_org, login):
    org, other = make_org(access="demo"), make_org(access="demo")
    t = datetime.now(timezone.utc).replace(microsecond=0)
    _receipt(org["org_id"], "login_events", 4, t - timedelta(days=2))
    _receipt(org["org_id"], "known_devices", 1, t - timedelta(days=1))
    _receipt(other["org_id"], "login_events", 9, t)
    d = _get(login, org, "/v1/proof/deletion-receipts", limit=1).json()
    assert d["total"] == 2 and d["page"] == 1 and d["limit"] == 1, d
    assert d["items"] == [{"kind": "known_devices", "day": (t - timedelta(days=1)).date().isoformat(),
                           "removed": 1, "period_days": 30,
                           "cutoff": (t - timedelta(days=31)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                           "at": (t - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")}], d
    d2 = _get(login, org, "/v1/proof/deletion-receipts", limit=1, page=2).json()
    assert [i["kind"] for i in d2["items"]] == ["login_events"]


def test_receipts_are_one_row_per_kind_per_day_newest_day_first(make_org, login):
    """Rework 1, 1: the list orders by the receipt's day, newest first, then by kind; a pass later in an older day
    does not lift that day's receipt above a newer day's."""
    org = make_org(access="demo")
    t = datetime.now(timezone.utc).replace(hour=12, minute=0, second=0, microsecond=0)
    _receipt(org["org_id"], "proof_results", 2, t - timedelta(days=1))
    _receipt(org["org_id"], "login_events", 3, t - timedelta(days=1))
    _receipt(org["org_id"], "known_devices", 5, t - timedelta(hours=1))
    with engine.begin() as conn:                         # yesterday's receipt touched again by a later pass
        conn.execute(text("UPDATE deletion_receipts SET purged_at = :t WHERE org_id = :o AND kind = 'login_events'"),
                     {"t": t, "o": org["org_id"]})
    d = _get(login, org, "/v1/proof/deletion-receipts").json()
    yesterday, today = (t - timedelta(days=1)).date().isoformat(), (t - timedelta(hours=1)).date().isoformat()
    assert [(i["day"], i["kind"]) for i in d["items"]] == [
        (today, "known_devices"), (yesterday, "login_events"), (yesterday, "proof_results")], d


def test_a_locked_workspace_still_reads_both_lists(make_org, login):
    org = make_org()                                    # locked: a free workspace nobody approved
    for path in ("/v1/proof/record-speed", "/v1/proof/deletion-receipts"):
        r = _get(login, org, path)
        assert r.status_code == 200, (path, r.status_code, r.text)


def test_neither_list_is_on_the_share_link(make_org, login):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    r = c.post("/v1/account/proof-link")
    assert r.status_code in (200, 201), r.text
    token = r.json()["token"]
    body = c.get(f"/v1/proof/shared/{token}").json()
    assert set(body) == {"workspace", "generated_at", "checks"}, body
    page = c.get(f"/proof/{token}").text
    assert "record-speed" not in page and "deletion" not in page.lower(), "a list reached the share page"


def test_record_speed_counts_the_first_days_early_records_in_a_session_west_of_utc(make_org):
    """Rework 1, 5: `CAST(:first AS date) AT TIME ZONE 'UTC'` read the session's zone twice, so in a session west of
    UTC the first day began hours late. A record at 01:00 UTC on the first day is counted under America/New_York."""
    from app.routers.proof import record_speed
    org = make_org(access="demo")
    now = datetime.now(timezone.utc)
    first = now.date() - timedelta(days=6)
    early = datetime(first.year, first.month, first.day, 1, tzinfo=timezone.utc)
    _records(org["org_id"], [(early, 2.0, "default")])
    db = SessionLocal()
    try:
        db.execute(text("SET LOCAL TIME ZONE 'America/New_York'"))
        out = record_speed(db, uuid.UUID(org["org_id"]), days=7, now=now)
    finally:
        db.rollback()
        db.close()
    item = out["items"][0]
    assert item["day"] == first.isoformat() and item["records"] == 1 and item["median_ms"] == 2000, item
