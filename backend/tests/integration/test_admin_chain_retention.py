"""#498 · the retention purge removes the start of the staff audit chain, and the chain still verifies honestly.

`purge_admin_actions` was a plain age DELETE with no regard for `seq`, and both walks (`verify_admin_chain`,
`recompute_admin_head`) start at seq 1. So 365 days after the first chained row the verifier would answer "entry 1
is missing" for good, indistinguishable from tampering, and anchoring (which refuses an unverified chain) would stop
with it. `test_admin_actions_retention.py` could not see it: its rows carry no `seq`.

Privacy §9 says staff-action logs are kept "for up to 365 days", so the rows still go. What changes: the purge removes
chained rows only as a prefix, all older than the window, and records the last one it removed (its seq and hash) in
the same transaction, under the chain's lock. Both walks start there, and a gap the record does not explain still
reads as missing.
"""

from __future__ import annotations

import datetime as dt
import json
import logging
import threading
import time
import uuid

import pytest
from sqlalchemy import text

from app.admin_audit import record_admin_action
from app.admin_chain import (ADMIN_CHAIN_GENESIS, ADMIN_CHAIN_LOCK, ADMIN_CHAIN_LOCK_TIMEOUT_MS,
                             ADMIN_CHAIN_PURGED_KEY, compute_admin_chain_hash, verify_admin_anchor,
                             verify_admin_chain)
from app.db import SessionLocal, engine
from app.models import AdminAction, AdminChainAnchor, StaffUser


@pytest.fixture(autouse=True)
def _no_anchors_either_side():
    """`admin_chain_anchors` is not in the conftest's TRUNCATE list (test_admin_chain_anchor.py clears its own), so
    the confirmed anchors these tests write would outlive them: a later test's staff chain then reads as covered
    (test_anchoring_stall.py's staff-chain stall did, in this branch's first full run)."""
    def clear():
        with engine.begin() as conn:
            conn.execute(text("DELETE FROM admin_chain_anchors"))
    clear()
    yield
    clear()


def _chain(staff_id: uuid.UUID, ages_days: list[int]) -> list[str]:
    """Chained rows 1..n, written as the writer writes them but `created_at` that many days ago. Returns the hashes."""
    now = dt.datetime.now(dt.timezone.utc)
    prev, hashes = ADMIN_CHAIN_GENESIS, []
    db = SessionLocal()
    try:
        for seq, age in enumerate(ages_days, start=1):
            created = now - dt.timedelta(days=age)
            h = compute_admin_chain_hash(seq=seq, prev_hash=prev, staff_user_id=staff_id, action="test.act",
                                         detail={"i": seq}, created_at=created)
            db.add(AdminAction(staff_user_id=staff_id, action="test.act", detail={"i": seq}, created_at=created,
                               seq=seq, prev_hash=prev, chain_hash=h))
            db.flush()
            prev = h
            hashes.append(h)
        db.commit()
    finally:
        db.close()
    return hashes


def _purge() -> int:
    from app import usage
    db = SessionLocal()
    try:
        return usage.purge_admin_actions(db, 365)
    finally:
        db.close()


def _verify() -> dict:
    db = SessionLocal()
    try:
        return verify_admin_chain(db)
    finally:
        db.close()


def _record(staff_id: uuid.UUID, action: str = "test.after") -> None:
    db = SessionLocal()
    try:
        record_admin_action(db, db.get(StaffUser, staff_id), action, detail={"after": True})
        db.commit()
    finally:
        db.close()


def _seqs() -> list[int]:
    with engine.begin() as conn:
        return [r[0] for r in conn.execute(text("SELECT seq FROM admin_actions ORDER BY seq"))]


def test_a_purged_chain_still_verifies_from_where_the_purge_stopped(make_staff):
    sid = uuid.UUID(make_staff()["id"])
    _chain(sid, [400, 390, 380, 10, 5])
    assert _verify()["ok"] is True
    assert _purge() == 3
    assert _seqs() == [4, 5]
    d = _verify()
    assert d["ok"] is True, d
    assert d["head_seq"] == 5 and d["purged_through_seq"] == 3


def test_the_chain_goes_on_after_a_purge(make_staff):
    sid = uuid.UUID(make_staff()["id"])
    _chain(sid, [400, 390, 380, 10, 5])
    _purge()
    _record(sid)
    assert _seqs() == [4, 5, 6]
    assert _verify()["ok"] is True


def test_a_deletion_the_purge_did_not_make_still_reads_as_missing(make_staff):
    sid = uuid.UUID(make_staff()["id"])
    _chain(sid, [400, 390, 380, 10, 5])
    _purge()
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM admin_actions WHERE seq = 4"))
    d = _verify()
    assert d["ok"] is False and d["kind"] == "missing" and d["first_broken_seq"] == 4


def test_a_purge_of_every_chained_row_continues_the_chain_rather_than_restarting_it(make_staff):
    sid = uuid.UUID(make_staff()["id"])
    hashes = _chain(sid, [400, 390])
    assert _purge() == 2
    _record(sid)
    with engine.begin() as conn:
        seq, prev = conn.execute(text("SELECT seq, prev_hash FROM admin_actions")).one()
    assert (seq, prev) == (3, hashes[-1])
    assert _verify()["ok"] is True


def test_the_anchor_still_checks_after_a_purge(make_staff):
    sid = uuid.UUID(make_staff()["id"])
    hashes = _chain(sid, [400, 390, 380, 10, 5])
    db = SessionLocal()
    try:
        db.add(AdminChainAnchor(root_hash=hashes[-1], last_seq=5, covers_from_seq=1, unchained_before=0,
                                chain="sepolia", status="confirmed",
                                confirmed_at=dt.datetime.now(dt.timezone.utc)))
        db.commit()
        assert verify_admin_anchor(db)["ok"] is True
    finally:
        db.close()
    _purge()
    db = SessionLocal()
    try:
        d = verify_admin_anchor(db)
    finally:
        db.close()
    assert d["ok"] is True, d


def _anchor_at(seq: int, root: str, age_days: float = 0) -> None:
    """A confirmed anchor of entry `seq`, published `age_days` ago: after that entry was written and before the next
    one was, as the anchor thread publishes them."""
    when = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=age_days)
    db = SessionLocal()
    try:
        db.add(AdminChainAnchor(root_hash=root, last_seq=seq, covers_from_seq=1, unchained_before=0,
                                chain="sepolia", status="confirmed", anchored_at=when, confirmed_at=when))
        db.commit()
    finally:
        db.close()


def _anchor_verdict() -> dict:
    db = SessionLocal()
    try:
        return verify_admin_anchor(db)
    finally:
        db.close()


def test_an_anchor_whose_entry_was_purged_reads_as_unknown_not_as_a_break(make_staff):
    """The published entry itself passed the window: nothing is left to recompute it from, and the purge recorded
    that it removed it. Absence (ok None), never a break."""
    sid = uuid.UUID(make_staff()["id"])
    hashes = _chain(sid, [400, 390, 380, 10, 5])
    _anchor_at(2, hashes[1], age_days=385)
    _purge()
    d = _anchor_verdict()
    assert d["ok"] is None and d["kind"] is None, d
    assert "retention window" in d["detail"]


def test_an_anchor_at_the_purge_point_reads_as_unknown_not_as_truncated_or_clean(make_staff):
    """Every chained row passed the window and the anchor's entry is the last one removed. Nothing is left to
    recompute, so the answer is absence: not "truncated" (the head is the record's), and not "matches" either (the
    security review: a record equal to the root proves nothing, a database writer can read both)."""
    sid = uuid.UUID(make_staff()["id"])
    hashes = _chain(sid, [400, 390])
    _anchor_at(2, hashes[-1], age_days=389)
    assert _purge() == 2
    d = _anchor_verdict()
    assert d["ok"] is None and d["kind"] is None, d


def test_a_purge_that_lands_mid_check_reads_as_absence_not_as_a_break(make_staff, monkeypatch):
    """Code-review: the anchor check reads the record in more than one statement, so a purge committing between
    the coverage read and the recompute found no rows to walk and answered "modified". The coverage is held to
    its pre-purge answer here, as that race leaves it; the check reads the record again and says absence."""
    from app import admin_chain
    sid = uuid.UUID(make_staff()["id"])
    hashes = _chain(sid, [400, 390, 380, 10, 5])
    _anchor_at(2, hashes[1], age_days=385)
    _purge()
    real = admin_chain.admin_chain_coverage
    monkeypatch.setattr(admin_chain, "admin_chain_coverage", lambda db: {**real(db), "purged_through_seq": None})
    d = _anchor_verdict()
    assert d["ok"] is None and d["kind"] is None, d


def test_a_forged_purge_of_entries_an_anchor_dates_inside_the_window_reads_as_a_break(make_staff):
    """Found by this branch's security review: the record is a row any database writer can write. An anchor of
    entry 2, published 25 days ago, shows entry 3 was written after it, inside the window; so a record saying the
    retention purge removed entries 1 to 3 is not the purge's, and both checks say so (at the base, a removed start
    read as "entry 1 is missing" and the anchor as "modified")."""
    sid = uuid.UUID(make_staff()["id"])
    hashes = _chain(sid, [400, 390, 20, 10, 5])
    _anchor_at(2, hashes[1], age_days=25)
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM admin_actions WHERE seq <= 3"))
        conn.execute(text("INSERT INTO platform_config (key, value) VALUES (:k, CAST(:v AS jsonb))"),
                     {"k": ADMIN_CHAIN_PURGED_KEY, "v": json.dumps({"seq": 3, "chain_hash": hashes[2]})})
    d = _verify()
    assert d["ok"] is False and d["kind"] == "missing" and d["first_broken_seq"] == 3, d
    a = _anchor_verdict()
    # L44 rework 1 · R3 · the chain check's word for the same fact (it was `modified` here)
    assert a["ok"] is False and a["kind"] == "missing", a


def test_rows_inside_the_window_are_never_purged(make_staff):
    """A clean prefix: an old row written after a young one waits for the young one (seq order is time order)."""
    sid = uuid.UUID(make_staff()["id"])
    _chain(sid, [400, 10, 380])
    assert _purge() == 1
    assert _seqs() == [2, 3]
    assert _verify()["ok"] is True


# ── rework 1 (MAIN's gate of 036b19fa) ────────────────────────────────────────

def _forge_record(seq: int, chain_hash: str) -> None:
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO platform_config (key, value) VALUES (:k, CAST(:v AS jsonb))"),
                     {"k": ADMIN_CHAIN_PURGED_KEY, "v": json.dumps({"seq": seq, "chain_hash": chain_hash})})


def _record_row():
    with engine.begin() as conn:
        return conn.execute(text("SELECT value FROM platform_config WHERE key = :k"),
                            {"k": ADMIN_CHAIN_PURGED_KEY}).scalar()


def test_a_forged_record_over_a_deleted_tail_reads_as_a_break_in_both_checks(make_staff):
    """Item 1. A record at or past a chained row that still exists contradicts itself: the purge removes a prefix
    and records its end in one transaction, so in any snapshot every remaining row lies past the record. A database
    writer deleted the tail (entries 4 and 5) and recorded {seq: 5}: at 036b19fa the walk ignored the record and
    read "unbroken" over 1..3, and the anchor check took the record for the head and answered absence."""
    sid = uuid.UUID(make_staff()["id"])
    hashes = _chain(sid, [20, 15, 10, 5, 3])
    _anchor_at(5, hashes[4], age_days=2)
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM admin_actions WHERE seq >= 4"))
    _forge_record(5, hashes[4])
    d = _verify()
    assert d["ok"] is False and d["kind"] == "out_of_order" and d["first_broken_seq"] == 1, d
    assert "still there" in d["detail"], d
    a = _anchor_verdict()
    # L44 · #586 · the walk's name for a record the table contradicts: it was `modified` here and `out_of_order` there
    assert a["ok"] is False and a["kind"] == "out_of_order" and "still there" in a["detail"], a


def test_the_purge_refuses_to_remove_a_prefix_that_does_not_verify(make_staff, caplog):
    """Item 2. The purge must not launder a break: an entry edited in the old part of the chain would vanish with
    the rows it removes, and the walk would read "unbroken" from the record on. It verifies the prefix first; a
    prefix that does not verify keeps every chained row, records nothing, and says so in the worker's log (the
    operator also sees the break itself in the console's chain check)."""
    sid = uuid.UUID(make_staff()["id"])
    _chain(sid, [400, 390, 380, 10, 5])
    with engine.begin() as conn:
        conn.execute(text("UPDATE admin_actions SET detail = CAST(:d AS jsonb) WHERE seq = 2"),
                     {"d": json.dumps({"i": 99})})
    with caplog.at_level(logging.ERROR, logger="foxy.usage"):
        assert _purge() == 0
    assert _seqs() == [1, 2, 3, 4, 5]
    assert _record_row() is None
    d = _verify()
    assert d["ok"] is False and d["kind"] == "modified" and d["first_broken_seq"] == 2, d
    assert any(r.levelno >= logging.ERROR and "refused" in r.getMessage() for r in caplog.records), caplog.text


def _hold_the_chain():
    """Another connection holding ADMIN_CHAIN_LOCK, as a staff action does while it records. Returns (conn, tx)."""
    conn = engine.connect()
    tx = conn.begin()
    conn.execute(text("SELECT pg_advisory_xact_lock(:cls, :obj)"),
                 {"cls": ADMIN_CHAIN_LOCK[0], "obj": ADMIN_CHAIN_LOCK[1]})
    return conn, tx


def _purge_in_a_thread(wait: float):
    """Run the purge where a held lock cannot hang the test: (finished in time, result, seconds)."""
    out: dict = {}

    def go():
        t0 = time.monotonic()
        out["removed"] = _purge()
        out["seconds"] = time.monotonic() - t0

    th = threading.Thread(target=go, daemon=True)
    th.start()
    th.join(wait)
    return th, out


def test_the_purge_takes_the_chain_lock_only_when_a_chained_row_is_past_the_window(make_staff):
    """Item 5. Every maintenance pass ran the purge, and every one took the platform chain's lock, which serialises
    every staff action and staff sign-in, even with nothing chained to remove. Nothing past the window: no lock."""
    sid = uuid.UUID(make_staff()["id"])
    _chain(sid, [10, 5])
    conn, tx = _hold_the_chain()
    try:
        th, out = _purge_in_a_thread(3)
        assert not th.is_alive(), "the purge waited on the chain's lock with nothing chained to remove"
        assert out["removed"] == 0
    finally:
        tx.rollback()
        conn.close()
        th.join(10)


def test_the_purge_waits_for_the_chain_no_longer_than_a_writer_does(make_staff, caplog):
    """Item 5. With something to remove, the lock is bounded as the writer's is (ADMIN_CHAIN_LOCK_TIMEOUT_MS): a
    held chain makes the pass skip the chained rows and say so, and the next pass removes them."""
    sid = uuid.UUID(make_staff()["id"])
    _chain(sid, [400, 10])
    conn, tx = _hold_the_chain()
    try:
        with caplog.at_level(logging.WARNING, logger="foxy.usage"):
            th, out = _purge_in_a_thread(ADMIN_CHAIN_LOCK_TIMEOUT_MS / 1000 + 5)
            assert not th.is_alive(), "the purge waited on the chain's lock without a bound"
        assert out["removed"] == 0 and _seqs() == [1, 2]
        assert any("busy" in r.getMessage() for r in caplog.records), caplog.text
    finally:
        tx.rollback()
        conn.close()
        th.join(30)
    assert _purge() == 1 and _seqs() == [2]


def test_after_a_purge_the_anchor_check_names_the_range_from_where_the_walk_starts(make_staff):
    """Item 6. After a purge through 3 the walk starts at 4, so a range that no longer recomputes is 4..5, not
    1..5: there is no entry 1 to blame."""
    sid = uuid.UUID(make_staff()["id"])
    hashes = _chain(sid, [400, 390, 380, 10, 5])
    _anchor_at(5, hashes[4], age_days=1)
    _purge()
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM admin_actions WHERE seq = 4"))
    a = _anchor_verdict()
    assert a["ok"] is False and "4..5" in a["detail"], a


# ── #579 · a bounded pass, one alert per break, and a purge error that stops nothing else ─────────────────────────

def _tamper(seq: int, i: int) -> None:
    with engine.begin() as conn:
        conn.execute(text("UPDATE admin_actions SET detail = CAST(:d AS jsonb) WHERE seq = :s"),
                     {"d": json.dumps({"i": i}), "s": seq})


def _chain_notices() -> list:
    from app.models import StaffNotification
    db = SessionLocal()
    try:
        return db.query(StaffNotification).filter(StaffNotification.target_type == "admin_chain").all()
    finally:
        db.close()


def test_one_pass_walks_and_removes_at_most_a_batch_and_the_next_pass_goes_on(make_staff, monkeypatch):
    """#579 · the walk ran under the chain's lock with no cap, and every staff action waits on that lock. A pass now
    walks and removes at most ADMIN_CHAIN_PURGE_BATCH chained rows (5,000), under the lock; the next pass goes on
    from the record, and the chain verifies after each."""
    from app import usage
    assert usage.ADMIN_CHAIN_PURGE_BATCH == 5000
    monkeypatch.setattr(usage, "ADMIN_CHAIN_PURGE_BATCH", 2)
    walked = []
    real_walk = usage.walk_admin_chain
    monkeypatch.setattr(usage, "walk_admin_chain",
                        lambda db, upto_seq=None: walked.append(upto_seq) or real_walk(db, upto_seq=upto_seq))
    sid = uuid.UUID(make_staff()["id"])
    _chain(sid, [400, 390, 380, 370, 380, 10])
    assert _purge() == 2 and _seqs() == [3, 4, 5, 6]
    assert _verify()["ok"] is True
    assert _purge() == 2 and _seqs() == [5, 6]
    assert _purge() == 1 and _seqs() == [6]
    assert _purge() == 0 and _seqs() == [6]
    assert walked == [2, 4, 5], walked
    d = _verify()
    assert d["ok"] is True and d["purged_through_seq"] == 5, d


def test_a_break_is_alerted_once_not_every_pass_and_a_new_break_again(make_staff, monkeypatch, caplog):
    """#579, the owner's option a (2026-10-17): while a break stands the purge keeps refusing (no chained row goes,
    nothing is recorded) and alerts ONCE per distinct break, through the worker's operator path (a durable
    `ops.` marker, a staff "system" notice and the ALERT_EMAIL message), not at ERROR on every 5-minute pass. A
    restarted worker does not alert again; a different break does."""
    from app import usage
    from app.config import get_settings
    s = get_settings()
    monkeypatch.setattr(s, "alert_email", "ops@example.test")
    sent = []
    monkeypatch.setattr(usage.email, "send_email", lambda **kw: sent.append(kw) or True)
    sid = uuid.UUID(make_staff()["id"])
    _chain(sid, [400, 390, 380, 10, 5])
    _tamper(2, 99)
    with caplog.at_level(logging.WARNING, logger="foxy.usage"):
        for _ in range(3):
            assert _purge() == 0
    assert _seqs() == [1, 2, 3, 4, 5] and _record_row() is None
    errors = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert len(errors) == 1 and "refused" in errors[0].getMessage(), caplog.text
    notices = _chain_notices()
    assert len(notices) == 1 and notices[0].kind == "system" and notices[0].level == "critical", notices
    assert "entry 2" in notices[0].body
    assert len(sent) == 1 and sent[0]["to"] == "ops@example.test" and "audit chain" in sent[0]["subject"]

    # a different break is a new alert
    _tamper(2, 2)
    _tamper(3, 77)
    assert _purge() == 0
    assert len(_chain_notices()) == 2 and len(sent) == 2
    assert any("entry 3" in n.body for n in _chain_notices())

    # mended, the purge goes on
    _tamper(3, 3)
    assert _purge() == 3 and _seqs() == [4, 5]


def test_an_error_in_the_staff_purge_leaves_the_other_purges_running(monkeypatch, caplog):
    """#579 · `run_once` called the purges in a row, so anything the staff purge raised (other than the busy lock it
    handles) skipped every purge after it that pass: login events, sessions, devices, workspaces."""
    from app import usage
    from app.config import get_settings
    called = []

    def boom(*a, **k):
        raise RuntimeError("walk failed")

    monkeypatch.setattr(usage, "purge_admin_actions", boom)
    for name in ("rollup_recent", "maintain_partitions", "alert_on_grading_failures"):
        monkeypatch.setattr(usage, name, lambda *a, **k: 0)
    for name in ("purge_login_events", "purge_dead_user_sessions", "purge_staff_sessions",
                 "purge_handoff_tokens", "purge_known_devices", "purge_deleted_workspaces"):
        monkeypatch.setattr(usage, name, lambda *a, _n=name, **k: called.append(_n) or 0)
    db = SessionLocal()
    try:
        with caplog.at_level(logging.ERROR, logger="foxy.usage"):
            usage.run_once(db, get_settings())
    finally:
        db.close()
    assert called == ["purge_login_events", "purge_dead_user_sessions", "purge_staff_sessions",
                      "purge_handoff_tokens", "purge_known_devices", "purge_deleted_workspaces"], called
    assert any("staff audit" in r.getMessage() for r in caplog.records), caplog.text


# ── #586 · the break marker clears when the chain verifies, every step of a pass is guarded, the alert's words ──────

def _break_marker():
    from app import usage
    from app.platform_config import get_marker
    db = SessionLocal()
    try:
        return get_marker(db, usage.ADMIN_CHAIN_BREAK_MARKER)
    finally:
        db.close()


def _alerts_to(monkeypatch) -> list:
    from app import usage
    from app.config import get_settings
    monkeypatch.setattr(get_settings(), "alert_email", "ops@example.test")
    sent = []
    monkeypatch.setattr(usage.email, "send_email", lambda **kw: sent.append(kw) or True)
    return sent


def test_586_a_break_mended_with_nothing_past_the_window_is_news_again_when_it_comes_back(make_staff, monkeypatch):
    """#586 · the marker was cleared only by a pass that deleted chained rows. A break mended while nothing was past
    the window kept its marker, so the same break at the same entry later was not alerted again. A pass with nothing
    to remove now walks the chain while a marker stands, and clears it when the chain verifies."""
    from app import usage
    sent = _alerts_to(monkeypatch)
    sid = uuid.UUID(make_staff()["id"])
    _chain(sid, [400, 390, 10])
    _tamper(2, 99)
    assert _purge() == 0 and len(_chain_notices()) == 1 and _break_marker()

    _tamper(2, 2)                                   # mended, and with a longer window nothing is past it
    db = SessionLocal()
    try:
        assert usage.purge_admin_actions(db, 1000) == 0
    finally:
        db.close()
    assert not _break_marker(), "a chain that verifies still carries the break marker"

    _tamper(2, 99)                                  # the same break, at the same entry, again
    assert _purge() == 0
    assert len(_chain_notices()) == 2 and len(sent) == 2, "the break came back and nobody was told"


def test_586_a_break_that_still_stands_keeps_its_marker_when_nothing_is_past_the_window(make_staff, monkeypatch):
    """The control: with nothing to remove, an unmended break is not cleared, and is not alerted twice."""
    from app import usage
    sent = _alerts_to(monkeypatch)
    sid = uuid.UUID(make_staff()["id"])
    _chain(sid, [400, 390, 10])
    _tamper(2, 99)
    assert _purge() == 0
    key = _break_marker()
    db = SessionLocal()
    try:
        assert usage.purge_admin_actions(db, 1000) == 0
    finally:
        db.close()
    assert _break_marker() == key and len(sent) == 1


def test_586_the_clearing_walk_stops_at_the_entry_the_marker_names(make_staff, monkeypatch):
    """Code review of #586: the clearing walk read the whole staff chain on every pass while a marker stood. A marker
    names its entry (`kind:seq`), so the walk goes no further than that entry."""
    from app import usage
    _alerts_to(monkeypatch)
    sid = uuid.UUID(make_staff()["id"])
    _chain(sid, [400, 390, 10, 9, 8, 7, 6])
    _tamper(2, 99)
    assert _purge() == 0 and _break_marker()
    _tamper(2, 2)
    walked = []
    real_walk = usage.walk_admin_chain
    monkeypatch.setattr(usage, "walk_admin_chain",
                        lambda db, upto_seq=None: walked.append(upto_seq) or real_walk(db, upto_seq=upto_seq))
    db = SessionLocal()
    try:
        assert usage.purge_admin_actions(db, 1000) == 0
    finally:
        db.close()
    assert walked == [2], walked
    assert not _break_marker()


def test_586_an_entry_still_missing_keeps_its_marker(make_staff, monkeypatch):
    """The bounded walk must reach the entry the marker names: a walk stopped at a still-missing entry N ends cleanly
    at N - 1, since a walk sees a gap only when a later row follows it."""
    from app import usage
    sent = _alerts_to(monkeypatch)
    sid = uuid.UUID(make_staff()["id"])
    _chain(sid, [400, 390, 380, 10, 9])
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM admin_actions WHERE seq = 2"))
    assert _purge() == 0
    key = _break_marker()
    assert key == "missing:2", key
    db = SessionLocal()
    try:
        assert usage.purge_admin_actions(db, 1000) == 0
    finally:
        db.close()
    assert _break_marker() == key and len(sent) == 1


def test_586_a_short_walk_marker_is_left_for_a_pass_that_deletes(make_staff, monkeypatch):
    """Code review of #586: a `short:<seq>` marker records a walk that did not reach the entry it was asked for,
    which `walk.broken` never reports; a whole walk that found no break said nothing about it, yet cleared it, and the
    next refusing pass paged again for the same incident. Only the kinds a walk reports are cleared this way."""
    from app import usage
    from app.platform_config import set_marker
    sid = uuid.UUID(make_staff()["id"])
    _chain(sid, [10, 9, 8])
    db = SessionLocal()
    try:
        set_marker(db, usage.ADMIN_CHAIN_BREAK_MARKER, "short:2")
        db.commit()
        assert usage.purge_admin_actions(db, 1000) == 0
    finally:
        db.close()
    assert _break_marker() == "short:2"


def test_590_the_alert_names_the_window_the_purge_was_given(make_staff, monkeypatch):
    """#590 · `_alert_admin_chain_break` took its "older than N days" from the settings, not from the window the purge
    was called with."""
    from app import usage
    sent = _alerts_to(monkeypatch)
    sid = uuid.UUID(make_staff()["id"])
    _chain(sid, [400, 390, 10])
    _tamper(2, 99)
    db = SessionLocal()
    try:
        assert usage.purge_admin_actions(db, 200) == 0
    finally:
        db.close()
    (notice,) = _chain_notices()
    assert "older than 200 days" in notice.body and "older than 200 days" in sent[0]["text"], notice.body


_RUN_ONCE_STEPS = ("rollup_recent", "maintain_partitions", "purge_admin_actions", "purge_login_events",
                   "purge_dead_user_sessions", "purge_staff_sessions", "purge_handoff_tokens", "purge_known_devices",
                   "purge_deleted_workspaces", "purge_proof_checks", "purge_internship_applications",
                   "alert_on_grading_failures")


@pytest.mark.parametrize("failing", _RUN_ONCE_STEPS)
def test_586_a_step_that_raises_leaves_every_other_step_of_the_pass_running(failing, monkeypatch, caplog):
    """#586 · `run_once` guarded only the staff purge (#579): `purge_login_events` raising, whose period Privacy §9
    publishes, or the rollup, still skipped every step after it that pass. Now each step runs on its own."""
    from app import usage
    from app.config import get_settings
    monkeypatch.setattr(get_settings(), "traffic_tracking_enabled", True)
    called = []

    def boom(*a, **k):
        raise RuntimeError(f"{failing} failed")

    for name in _RUN_ONCE_STEPS:
        monkeypatch.setattr(usage, name, boom if name == failing else (lambda *a, _n=name, **k: called.append(_n) or 0))
    db = SessionLocal()
    try:
        with caplog.at_level(logging.ERROR, logger="foxy.usage"):
            usage.run_once(db, get_settings())
    finally:
        db.close()
    assert called == [n for n in _RUN_ONCE_STEPS if n != failing], called
    assert any(r.levelno >= logging.ERROR and r.exc_info for r in caplog.records), caplog.text


def test_the_writer_and_the_purge_share_one_lock_helper():
    """#579 · `record_admin_action` and the purge each carried the same lock-with-timeout sequence; one helper now."""
    import inspect
    from app import admin_audit, admin_chain, usage
    assert callable(admin_chain.take_admin_chain_lock)
    for fn in (admin_audit.record_admin_action, usage.purge_admin_actions):
        src = inspect.getsource(fn)
        assert "take_admin_chain_lock(" in src, fn.__name__
        assert "pg_advisory_xact_lock" not in src and "SET LOCAL" not in src, fn.__name__


def test_592_an_unmended_break_is_walked_at_most_once_an_hour(make_staff, monkeypatch):
    """#592 · while a marker stood, every pass with nothing past the window walked the chain up to its entry again
    (every five minutes, the worker's purge), to see whether the break had been mended. A walk that finds it still
    broken is now remembered for that marker, and the next walk waits `ADMIN_CHAIN_MEND_CHECK_EVERY`; a pass that
    deletes still walks, and a new break is walked at once."""
    from datetime import datetime, timedelta, timezone
    from app import usage
    from app.platform_config import set_marker
    _alerts_to(monkeypatch)
    sid = uuid.UUID(make_staff()["id"])
    _chain(sid, [400, 390, 10])
    _tamper(2, 99)
    assert _purge() == 0 and _break_marker()
    walked = []
    real_walk = usage.walk_admin_chain
    monkeypatch.setattr(usage, "walk_admin_chain",
                        lambda db, upto_seq=None: walked.append(upto_seq) or real_walk(db, upto_seq=upto_seq))

    def idle_pass():
        db = SessionLocal()
        try:
            assert usage.purge_admin_actions(db, 1000) == 0
        finally:
            db.close()

    idle_pass()
    idle_pass()
    assert walked == [2], walked
    db = SessionLocal()                             # an hour and a minute on
    try:
        set_marker(db, usage.ADMIN_CHAIN_MEND_CHECKED_MARKER, f"{_break_marker()}|"
                   + (datetime.now(timezone.utc) - usage.ADMIN_CHAIN_MEND_CHECK_EVERY
                      - timedelta(minutes=1)).isoformat())
        db.commit()
    finally:
        db.close()
    _tamper(2, 2)                                   # mended meanwhile
    idle_pass()
    assert walked == [2, 2], walked
    assert not _break_marker()


def test_l27_a_mended_break_clears_its_walk_record_too(make_staff, monkeypatch):
    """L27 · #616 · `_clear_mended_break` cleared the break's marker when the chain verified again, and left
    `ops.admin_chain_break_checked` (the walk it remembered for that break) behind, naming a break that is gone. The
    two go together now."""
    from datetime import datetime, timedelta, timezone
    from app import usage
    from app.platform_config import get_marker, set_marker
    _alerts_to(monkeypatch)
    sid = uuid.UUID(make_staff()["id"])
    _chain(sid, [400, 390, 10])
    _tamper(2, 99)
    assert _purge() == 0 and _break_marker()
    db = SessionLocal()
    try:
        assert usage.purge_admin_actions(db, 1000) == 0          # walks, finds it still broken, remembers that
        assert get_marker(db, usage.ADMIN_CHAIN_MEND_CHECKED_MARKER)
        set_marker(db, usage.ADMIN_CHAIN_MEND_CHECKED_MARKER, f"{_break_marker()}|"
                   + (datetime.now(timezone.utc) - usage.ADMIN_CHAIN_MEND_CHECK_EVERY
                      - timedelta(minutes=1)).isoformat())
        db.commit()
    finally:
        db.close()
    _tamper(2, 2)                                                  # mended
    db = SessionLocal()
    try:
        assert usage.purge_admin_actions(db, 1000) == 0
        db.commit()
        assert not _break_marker()
        assert not get_marker(db, usage.ADMIN_CHAIN_MEND_CHECKED_MARKER), "the walk record outlived its break"
    finally:
        db.close()
