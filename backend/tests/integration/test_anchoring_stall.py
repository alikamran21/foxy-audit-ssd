"""#397 · anchoring stalled: events arrive, nothing confirms, and now something says so.

Production's hourly Sepolia anchoring last confirmed on 2026-08-23 and the platform
reported `failed_latest = 0, stale_latest = 0` for the month after, because both
figures read RECEIPTS and a sweep that never reaches the provider writes none.
The signal here reads the LEDGER: the oldest event above the newest confirmed
anchor, older than the worker's grace (2 x ANCHOR_INTERVAL_SECONDS, or the
tier's cadence + one interval where that is longer).

Clock control is by planting: `created_at` is written explicitly, so the test
does not wait and does not patch `datetime`. Every test goes through the route.

The moment those plants are measured from is taken INSIDE each test (`_ago`),
never at import (#401): a module-level `NOW` aged by however long the suite ran
before this file, and the 2 h 40 m plant against a 3 h grace had only ~20
minutes of slack before it read as a stall on an unchanged `main`.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from app.config import get_settings
from app.db import SessionLocal
from app.models import StaffNotification


def _plant_event(oid, seq, when):
    db = SessionLocal()
    try:
        h = uuid.uuid4().hex * 2
        db.execute(text(
            "INSERT INTO audit_logs (id, org_id, seq, prompt_hash, response_hash,"
            " token_count, policy_tag, prev_hash, chain_hash, agent, grading_status,"
            " created_at) VALUES (gen_random_uuid(), :oid, :seq, :h, :h, 1, 't',"
            " :h, :h, 'a', 'graded', :at)"),
            {"oid": uuid.UUID(str(oid)), "seq": seq, "h": h, "at": when})
        db.commit()
    finally:
        db.close()


def _plant_anchor(oid, last_seq, status="confirmed", when=None):
    when = when or datetime.now(timezone.utc)
    db = SessionLocal()
    try:
        db.execute(text(
            "INSERT INTO chain_anchors (id, org_id, root_hash, last_seq, chain,"
            " tx_hash, status, anchored_at, confirmed_at) VALUES (gen_random_uuid(),"
            " :oid, :h, :seq, 'sepolia', :tx, :st, :at, :cf)"),
            {"oid": uuid.UUID(str(oid)), "h": uuid.uuid4().hex * 2, "seq": last_seq,
             "tx": "0x" + uuid.uuid4().hex * 2, "st": status, "at": when,
             "cf": when if status == "confirmed" else None})
        db.commit()
    finally:
        db.close()


def _backdate_staff_actions(when):
    db = SessionLocal()
    try:
        n = db.execute(text("UPDATE admin_actions SET created_at = :at WHERE seq IS NOT NULL"),
                       {"at": when}).rowcount
        db.commit()
        return n
    finally:
        db.close()


def _anchoring_on(monkeypatch, interval=3600):
    s = get_settings()
    monkeypatch.setattr(s, "anchor_enabled", True)
    monkeypatch.setattr(s, "anchor_interval_seconds", interval)
    return s


def _ago(**kw) -> datetime:
    """`now` at the moment the test asks, minus a `timedelta(**kw)`. A function,
    not a module constant (#401) — `days=3` is past every tier's grace (free =
    24 h + 1 h), `minutes=10` is inside every grace (the shortest is 2 h), and
    `hours=2, minutes=40` sits 20 minutes inside the hourly grace, which is all
    the slack an import-time constant had."""
    return datetime.now(timezone.utc) - timedelta(**kw)


def _beat():
    """A fresh worker heartbeat, so Overall is decided by the anchors and not by
    the missing worker every test would otherwise report."""
    db = SessionLocal()
    try:
        db.execute(text("INSERT INTO worker_heartbeat (id, beat_at) VALUES (1, now())"
                        " ON CONFLICT (id) DO UPDATE SET beat_at = now()"))
        db.commit()
    finally:
        db.close()


def _health(make_staff, staff_login):
    _beat()
    s = make_staff()
    c = staff_login(s["email"], s["password"])
    return c, c.get("/admin/v1/health").json()


# ── the signal, through the route ───────────────────────────────────────────

def test_events_with_no_confirmed_anchor_past_the_grace_read_stalled(
        make_org, make_staff, staff_login, monkeypatch):
    """THE ENTRY'S CASE: anchoring on, events arrived, nothing confirmed. At
    HEAD this org read `failed_latest 0, stale_latest 0, status ok` and Overall
    read ok — the shape production has shown since 2026-08-23."""
    _anchoring_on(monkeypatch)
    org = make_org()
    planted_at = _ago(days=3)
    _plant_event(org["org_id"], 1, planted_at)
    c, h = _health(make_staff, staff_login)
    a = h["anchors"]
    assert a["status"] == "stalled", a
    assert a["stalled"] is True
    assert a["stalled_orgs"] == [org["org_id"]]
    assert a["stall_grace_seconds"] == 7200
    assert a["oldest_unanchored_event_at"] is not None
    planted = datetime.fromisoformat(a["oldest_unanchored_event_at"])
    assert abs(planted - planted_at) < timedelta(seconds=1)
    assert h["status"] == "degraded", "Overall must read degraded on a stall"
    # and the receipt-based figures still say nothing, which is the point
    assert a["failed_latest"] == 0 and a["stale_latest"] == 0
    # the alert centre derives one platform alert from it
    ids = {i["id"]: i for i in c.get("/admin/v1/alerts").json()["items"]}
    assert "anchor.stalled" in ids, sorted(ids)
    assert ids["anchor.stalled"]["level"] == "critical"
    assert "1 customer chain(s)" in ids["anchor.stalled"]["detail"]


def test_a_confirmed_anchor_that_reaches_the_head_is_not_a_stall(
        make_org, make_staff, staff_login, monkeypatch):
    _anchoring_on(monkeypatch)
    org = make_org()
    three_days_ago = _ago(days=3)
    _plant_event(org["org_id"], 1, three_days_ago)
    _plant_event(org["org_id"], 2, three_days_ago)
    _plant_anchor(org["org_id"], last_seq=2, when=three_days_ago + timedelta(hours=1))
    _, h = _health(make_staff, staff_login)
    a = h["anchors"]
    assert a["stalled"] is False and a["stalled_orgs"] == [], a
    assert a["status"] == "ok"
    assert h["status"] == "ok"


def test_an_old_confirmed_anchor_with_newer_events_is_the_production_shape(
        make_org, make_staff, staff_login, monkeypatch):
    """The last confirmed anchor is real and old (08-23); events kept arriving
    after it. The org HAS a confirmed anchor, so `latest_by_org` sees a healthy
    receipt — and the chain is stalled all the same."""
    _anchoring_on(monkeypatch)
    org = make_org()
    _plant_event(org["org_id"], 1, _ago(days=30))
    _plant_anchor(org["org_id"], last_seq=1, when=_ago(days=29))
    uncovered_at = _ago(days=3)
    _plant_event(org["org_id"], 2, uncovered_at)
    _, h = _health(make_staff, staff_login)
    a = h["anchors"]
    assert a["stalled"] is True and a["stalled_orgs"] == [org["org_id"]], a
    assert a["latest_confirmed_at"] is not None, "the old anchor is still reported"
    assert abs(datetime.fromisoformat(a["oldest_unanchored_event_at"]) - uncovered_at) \
        < timedelta(seconds=1), "the stall began at the first UNCOVERED event, not the first event"


def test_a_recent_uncovered_event_is_inside_the_grace(
        make_org, make_staff, staff_login, monkeypatch):
    """The worker is allowed 2 x the interval; an event ten minutes old with no
    anchor yet is the normal state between sweeps, not a stall."""
    _anchoring_on(monkeypatch)
    org = make_org()
    _plant_event(org["org_id"], 1, _ago(minutes=10))
    _, h = _health(make_staff, staff_login)
    assert h["anchors"]["stalled"] is False, h["anchors"]
    assert h["status"] == "ok"


def test_with_anchoring_off_nothing_is_stalled(make_org, make_staff, staff_login, monkeypatch):
    """A deployment that never switched anchoring on promised no anchors; the
    same ledger reads `stalled: False`, with `enabled: False` beside it."""
    s = get_settings()
    monkeypatch.setattr(s, "anchor_enabled", False)
    org = make_org()
    _plant_event(org["org_id"], 1, _ago(days=3))
    _, h = _health(make_staff, staff_login)
    a = h["anchors"]
    assert a["enabled"] is False and a["stalled"] is False, a
    assert a["status"] == "ok" and h["status"] == "ok"


def test_the_grace_follows_the_tier_cadence_where_that_is_longer(
        make_org, make_staff, staff_login, monkeypatch):
    """A free-tier org is anchored at most daily (6E), so an event six hours old
    with no anchor is the cadence working, not a stall — and the same six-hour
    gap on an hourly tier IS one. The grace is max(2 x interval, cadence + interval)."""
    _anchoring_on(monkeypatch)
    free, hourly = make_org(), make_org()
    db = SessionLocal()
    try:
        db.execute(text("UPDATE organizations SET plan_tier = 'free' WHERE id = :o"),
                   {"o": uuid.UUID(free["org_id"])})
        db.execute(text("UPDATE organizations SET plan_tier = 'enterprise' WHERE id = :o"),
                   {"o": uuid.UUID(hourly["org_id"])})
        db.commit()
    finally:
        db.close()
    six_hours_ago = _ago(hours=6)
    _plant_event(free["org_id"], 1, six_hours_ago)
    _plant_event(hourly["org_id"], 1, six_hours_ago)
    _, h = _health(make_staff, staff_login)
    assert h["anchors"]["stalled_orgs"] == [hourly["org_id"]], h["anchors"]


def test_the_staff_chain_is_watched_too(make_org, make_staff, staff_login, monkeypatch):
    """The staff sign-in that fetches the page is itself a chained admin action;
    backdated past the grace with no staff-chain anchor, it is a stall of the
    other chain the worker anchors."""
    _anchoring_on(monkeypatch)
    _beat()
    s = make_staff()
    c = staff_login(s["email"], s["password"])
    assert _backdate_staff_actions(_ago(days=3)) >= 1, "the login recorded no chained action"
    h = c.get("/admin/v1/health").json()
    a = h["anchors"]
    assert a["staff_chain_stalled"] is True and a["stalled"] is True, a
    assert a["stalled_orgs"] == []
    assert h["status"] == "degraded"
    detail = next(i for i in c.get("/admin/v1/alerts").json()["items"]
                  if i["id"] == "anchor.stalled")["detail"]
    assert "the staff chain" in detail


# ── once per stall ──────────────────────────────────────────────────────────

def test_staff_are_notified_once_per_stall_and_again_for_a_new_one(
        make_org, make_staff, monkeypatch):
    """Durable dedup keyed on the stall's oldest unanchored event: a second pass
    (or a restarted worker) stages nothing; covering the event ends the stall;
    a later uncovered event past the grace is a new stall and a new notice."""
    from app import anchor as anchor_mod
    s = _anchoring_on(monkeypatch)
    monkeypatch.setattr(s, "alert_email", "ops@example.test")
    sent = []
    monkeypatch.setattr(anchor_mod.email, "send_email",
                        lambda **kw: sent.append(kw) or True)
    staff = make_staff()
    org = make_org()
    _plant_event(org["org_id"], 1, _ago(days=3))

    def rows():
        db = SessionLocal()
        try:
            return db.query(StaffNotification).filter(
                StaffNotification.target_type == "anchoring").all()
        finally:
            db.close()

    db = SessionLocal()
    try:
        assert anchor_mod.notify_if_anchoring_stalled(db, s) is True
        assert anchor_mod.notify_if_anchoring_stalled(db, s) is False, "paged twice for one stall"
    finally:
        db.close()
    first = rows()
    assert len(first) == 1 and str(first[0].staff_user_id) == staff["id"]
    assert first[0].kind == "system" and first[0].level == "critical"
    assert first[0].title == "Anchoring stalled"
    assert "1 customer chain(s)" in first[0].body
    assert len(sent) == 1 and sent[0]["to"] == "ops@example.test"
    assert "stalled" in sent[0]["subject"]

    # a restarted worker holds no memory of the page and must not repeat it
    db = SessionLocal()
    try:
        assert anchor_mod.notify_if_anchoring_stalled(db, s) is False
    finally:
        db.close()
    assert len(rows()) == 1 and len(sent) == 1

    # the stall ends: the event is covered
    _plant_anchor(org["org_id"], last_seq=1)
    db = SessionLocal()
    try:
        assert anchor_mod.anchoring_stall(db, s)["stalled"] is False
        assert anchor_mod.notify_if_anchoring_stalled(db, s) is False
    finally:
        db.close()

    # a new stall, on a new oldest event, is a new notice
    _plant_event(org["org_id"], 2, _ago(days=3) + timedelta(hours=2))
    db = SessionLocal()
    try:
        assert anchor_mod.notify_if_anchoring_stalled(db, s) is True
    finally:
        db.close()
    assert len(rows()) == 2 and len(sent) == 2
    assert len({r.target_id for r in rows()}) == 2, "two stalls, two keys"


def test_the_worker_loop_calls_the_pager():
    """The signal is wired into `_anchor_loop`, not merely defined. Read from
    the source so a refactor that drops the call fails here rather than in
    production a month later."""
    import inspect
    from app import worker
    src = inspect.getsource(worker._anchor_loop)
    assert "notify_if_anchoring_stalled(db, s)" in src


# ── the Passport says what the witness covers ───────────────────────────────
#
# The document helpers are the ones test_passport_document.py already trusts:
# the PDF renderer is stubbed and the HTML it was handed is read back.

from tests.integration.test_passport_document import (  # noqa: E402
    _flat, _html, _ingest, _section)


def _plant_confirmed(org, last_seq, when, chain="sepolia"):
    _plant_anchor(org["org_id"], last_seq=last_seq, when=when)


def test_the_passport_states_the_last_confirmed_anchors_date_and_reach(
        make_org, client, monkeypatch):
    """Three events this period; the only confirmed anchor is dated a month ago
    and covers sequence 1. At HEAD §07 said "this root was published to a public
    chain, so ... tampering with any earlier record is detectable" and §09 said
    the closing paragraph for a covered period, over two records no anchor has
    ever seen."""
    org = make_org(access="demo")
    _ingest(client, org, 3)
    old = datetime(2026, 8, 23, 12, 25, 0, tzinfo=timezone.utc)
    _plant_confirmed(org, last_seq=1, when=old)
    body = _flat(_html(client, org, monkeypatch).split("<body>", 1)[1])
    s07 = _flat(_section(body, "Public chain anchor"))
    s09 = _flat(_section(body, "How to verify this independently"))
    assert "CONFIRMED on-chain" in s07
    assert "2026-08-23 12:25:00 UTC" in s07, "the witness's date is not stated"
    assert "most recent confirmed anchor, dated 2026-08-23 12:25:00 UTC" in s07
    assert "covers records only up to sequence 1" in s07
    assert "The 2 records of this period after it (through sequence 3) are not covered" in s07
    assert "tampering with any record up to sequence 1 is detectable" in s07
    assert "A confirmed anchor covers this period" not in s09
    assert "dated 2026-08-23 12:25:00 UTC" in s09 and "covers records only up to sequence 1" in s09
    # the explorer link is still offered for the root that WAS published
    assert "etherscan.io" in s09


def test_a_confirmed_anchor_at_the_head_still_reads_as_covering(
        make_org, client, monkeypatch):
    """The control: the witness reaches the period's last record, so nothing
    about reach is added and the existing sentences stand."""
    org = make_org(access="demo")
    _ingest(client, org, 3)
    _plant_confirmed(org, last_seq=3, when=datetime.now(timezone.utc))
    body = _flat(_html(client, org, monkeypatch).split("<body>", 1)[1])
    s07 = _flat(_section(body, "Public chain anchor"))
    assert "covers records only up to" not in s07
    assert "not covered by any confirmed anchor" not in s07


def test_a_newer_failed_attempt_does_not_displace_the_witness(
        make_org, client, monkeypatch):
    """The newest receipt is a failed attempt from today; the most recent
    CONFIRMED anchor is the one §07 describes, with the attempt named beside it.
    At HEAD `latest_anchor` (any status) made §07 read FAILED and §09 read "No
    confirmed public-chain anchor covers this period" over a period an older
    anchor did cover."""
    org = make_org(access="demo")
    _ingest(client, org, 2)
    _plant_confirmed(org, last_seq=2, when=datetime.now(timezone.utc) - timedelta(hours=2))
    _plant_anchor(org["org_id"], last_seq=2, status="failed")
    body = _flat(_html(client, org, monkeypatch).split("<body>", 1)[1])
    s07 = _flat(_section(body, "Public chain anchor"))
    s09 = _flat(_section(body, "How to verify this independently"))
    assert "CONFIRMED on-chain" in s07
    assert "Latest attempt FAILED" in s07 and "confirmed nothing" in s07
    assert "This anchoring attempt failed and confirms nothing" not in s07
    assert "No confirmed public-chain anchor covers this period" not in s09


def test_a_confirmed_anchor_passport_never_says_pending(make_org, client, monkeypatch):
    """HIGH (deploy-b3 review) · splitting §07's if/elif chain left the pending
    sentence under a bare `else`, so every CONFIRMED anchor printed "This anchor
    is pending confirmation. Until it is confirmed, nothing here is checkable"
    right after "checkable by a third party". Both covering and short witnesses."""
    for last_seq in (3, 1):
        org = make_org(access="demo")
        _ingest(client, org, 3)
        _plant_confirmed(org, last_seq=last_seq, when=datetime.now(timezone.utc))
        body = _flat(_html(client, org, monkeypatch).split("<body>", 1)[1])
        s07 = _flat(_section(body, "Public chain anchor"))
        assert "pending confirmation" not in s07, f"last_seq={last_seq}: {s07[-400:]}"
        assert "Until it is confirmed" not in s07
        assert "confirms nothing" not in s07


def test_once_per_stall_holds_when_no_staff_wants_system_notifications(
        make_org, make_staff, monkeypatch):
    """MEDIUM (deploy-b3 review) · the dedup was keyed on the staff_notifications
    rows `broadcast` creates, and with every staff member's `notify_system` off
    it creates none — so ALERT_EMAIL went out every sweep. The marker is now a
    platform_config row written in the same commit, whoever is notified."""
    from app import anchor as anchor_mod
    from app.models import StaffUser
    from app.platform_config import get_marker
    s = _anchoring_on(monkeypatch)
    monkeypatch.setattr(s, "alert_email", "ops@example.test")
    sent = []
    monkeypatch.setattr(anchor_mod.email, "send_email", lambda **kw: sent.append(kw) or True)
    staff = make_staff()
    db = SessionLocal()
    try:
        db.get(StaffUser, uuid.UUID(staff["id"])).preferences = {"notify_system": False}
        db.commit()
    finally:
        db.close()
    org = make_org()
    _plant_event(org["org_id"], 1, _ago(days=3))
    for i in range(3):
        db = SessionLocal()
        try:
            got = anchor_mod.notify_if_anchoring_stalled(db, s)
        finally:
            db.close()
        assert got is (i == 0), f"pass {i}: {got}"
    assert len(sent) == 1, f"ALERT_EMAIL sent {len(sent)} times for one stall"
    db = SessionLocal()
    try:
        assert db.query(StaffNotification).count() == 0, "nobody wanted one, none was written"
        assert get_marker(db, anchor_mod.STALL_MARKER) is not None
    finally:
        db.close()


def test_the_grace_carries_one_interval_of_slack_for_sweep_drift(
        make_org, make_staff, staff_login, monkeypatch):
    """Review finding 5 · sweeps are not exactly an interval apart (each adds
    its own work time before sleeping), so cadence + interval can be missed
    by an honest anchor. Grace is cadence + 2 x interval: on an hourly tier a
    2 h 40 m-old uncovered event is inside it; a 3 h 20 m-old one is not."""
    _anchoring_on(monkeypatch)
    inside, outside = make_org(), make_org()
    db = SessionLocal()
    try:
        for o in (inside, outside):
            db.execute(text("UPDATE organizations SET plan_tier = 'enterprise' WHERE id = :o"),
                       {"o": uuid.UUID(o["org_id"])})
        db.commit()
    finally:
        db.close()
    _plant_event(inside["org_id"], 1, _ago(hours=2, minutes=40))
    _plant_event(outside["org_id"], 1, _ago(hours=3, minutes=20))
    _, h = _health(make_staff, staff_login)
    assert h["anchors"]["stalled_orgs"] == [outside["org_id"]], h["anchors"]
