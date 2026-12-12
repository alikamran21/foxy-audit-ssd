"""#570 · a lead write that loses a race for the same address keeps its note and its email.

One live lead per address is enforced by a partial unique index. `upsert_lead` read first and inserted when it found
nothing; an insert that lost the race to another request (a public form and Book a demo for the same address)
answered "updated" and dropped its own note and its priority email, so the workspace read as having asked for a demo
with nothing in the lead to show it. And the existing-lead branch read the message, appended, and wrote it back with
no row lock, so two appends at once kept only one note.

Both overlaps are forced here, not hoped for: another transaction holds its write open while the request runs, and
commits only once the request is waiting on it.
"""

from __future__ import annotations

import threading
import time

from fastapi import BackgroundTasks
from sqlalchemy import text

from app.db import SessionLocal, engine
from app.routers import leads
from app.routers.leads import LeadRequest

EMAIL = "race@lead-570.test"


def _upsert_in_a_thread(payload: LeadRequest, keep_existing: bool = False):
    out: dict = {"tasks": BackgroundTasks()}

    def go():
        db = SessionLocal()
        try:
            out["result"] = leads.upsert_lead(db, out["tasks"], payload, keep_existing=keep_existing)
        except Exception as exc:                # noqa: BLE001 - reported by the test
            out["error"] = exc
        finally:
            db.close()

    th = threading.Thread(target=go, daemon=True)
    th.start()
    return th, out


def _wait_until_blocked(timeout: float = 10.0) -> None:
    """Until some other backend is waiting on a lock: the request has reached the write the open transaction holds."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with engine.connect() as c:
            n = c.execute(text("SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock' "
                               "AND datname = current_database()")).scalar()
        if n:
            return
        time.sleep(0.05)
    raise AssertionError("the request never waited on the open transaction")


def _lead() -> tuple[str, str]:
    with engine.connect() as c:
        return c.execute(text("SELECT source, message FROM marketing_leads WHERE lower(email) = :e"),
                         {"e": EMAIL}).one()


def _notified(out: dict) -> list:
    return [t for t in out["tasks"].tasks if t.func is leads._notify_priority_contact]


def test_an_insert_that_loses_the_race_adds_its_note_and_sends_its_email():
    conn = engine.connect()
    tx = conn.begin()
    try:
        conn.execute(text("INSERT INTO marketing_leads (id, email, source, message, status, created_at) "
                          "VALUES (gen_random_uuid(), :e, 'contact', 'the public form''s note', 'new', now())"),
                     {"e": EMAIL})
        th, out = _upsert_in_a_thread(LeadRequest(
            email=EMAIL, source="demo", subject="demo request from the app",
            message="asked for a demo from the plan page"), keep_existing=True)
        _wait_until_blocked()
        tx.commit()
    finally:
        conn.close()
    th.join(15)
    assert not th.is_alive() and "error" not in out, out
    assert out["result"].status == "updated" and out["result"].id
    source, message = _lead()
    assert source == "contact", "Book a demo keeps the existing lead's source"
    assert "the public form's note" in message and "asked for a demo from the plan page" in message, message
    assert len(_notified(out)) == 1, "the losing request's priority email was dropped"


def test_586_a_loser_whose_winner_is_churned_in_the_same_instant_keeps_its_note_and_its_email(monkeypatch):
    """#586 · after losing the insert race the request re-read the live lead, and when staff had churned the winner
    in that instant there was none: it answered "updated" with no id and dropped its note and its email. The churned
    row no longer holds the address (the index is on live leads only), so the request now inserts again."""
    real = leads._live_lead_locked
    calls = []

    def racing(db, email):
        calls.append(email)
        if len(calls) == 2:                      # staff churn the winner just before this request reads it again
            with engine.begin() as c:
                c.execute(text("UPDATE marketing_leads SET status = 'churned' WHERE lower(email) = :e"), {"e": EMAIL})
        found = real(db, email)
        if len(calls) == 1:                      # another request's insert lands just after this request's first read
            with engine.begin() as c:
                c.execute(text("INSERT INTO marketing_leads (id, email, source, message, status, created_at) "
                               "VALUES (gen_random_uuid(), :e, 'contact', 'the public form''s note', 'new', now())"),
                          {"e": EMAIL})
        return found

    monkeypatch.setattr(leads, "_live_lead_locked", racing)
    tasks = BackgroundTasks()
    db = SessionLocal()
    try:
        result = leads.upsert_lead(db, tasks, LeadRequest(
            email=EMAIL, source="demo", subject="demo request from the app",
            message="asked for a demo from the plan page"), keep_existing=True)
    finally:
        db.close()
    assert result.status == "created" and result.id, result
    with engine.connect() as c:
        live = c.execute(text("SELECT id, message FROM marketing_leads WHERE lower(email) = :e AND status <> 'churned'"),
                         {"e": EMAIL}).all()
    assert len(live) == 1 and str(live[0].id) == result.id, live
    assert "asked for a demo from the plan page" in live[0].message, "the losing request's note was dropped"
    assert len(_notified({"tasks": tasks})) == 1, "the losing request's priority email was dropped"


def test_586_an_insert_refused_for_any_other_reason_is_raised_not_answered_as_a_lost_race():
    """Code review of #586: every IntegrityError was taken for the live-lead index's race, retried, and after three
    answered "updated" with no id, so a refusal from any other constraint (a future CHECK or foreign key) would drop
    the note with a log line pointing the wrong way. Only `uq_leads_email_active` is a race now; anything else is
    raised, as an error, after the rollback."""
    import pytest
    from sqlalchemy.exc import IntegrityError

    db = SessionLocal()
    tries = []

    def refused():
        tries.append(1)
        db.rollback()
        raise IntegrityError("INSERT INTO marketing_leads ...", {}, Exception("violates check constraint ck_other"))

    db.commit = refused
    try:
        with pytest.raises(IntegrityError, match="ck_other"):
            leads.upsert_lead(db, BackgroundTasks(), LeadRequest(email=EMAIL, source="contact", message="a note"))
    finally:
        db.close()
    assert tries == [1], "a refusal that is not the race was retried"


def test_two_notes_appended_at_once_both_survive():
    with engine.begin() as c:
        c.execute(text("INSERT INTO marketing_leads (id, email, source, message, status, created_at) "
                       "VALUES (gen_random_uuid(), :e, 'contact', 'first', 'new', now())"), {"e": EMAIL})
    conn = engine.connect()
    tx = conn.begin()
    try:
        # Another request's append, mid-flight: it holds the row and has not committed.
        conn.execute(text("SELECT 1 FROM marketing_leads WHERE lower(email) = :e FOR UPDATE"), {"e": EMAIL})
        conn.execute(text("UPDATE marketing_leads SET message = message || E'\\n\\n--- support ---\\nsecond' "
                          "WHERE lower(email) = :e"), {"e": EMAIL})
        th, out = _upsert_in_a_thread(LeadRequest(email=EMAIL, source="enterprise", subject="sales",
                                                  message="third"))
        _wait_until_blocked()
        tx.commit()
    finally:
        conn.close()
    th.join(15)
    assert not th.is_alive() and "error" not in out, out
    _, message = _lead()
    assert "first" in message and "second" in message and "third" in message, message


def test_a_session_that_already_holds_the_lead_appends_to_the_committed_note():
    """L3 rework 1: `_live_lead_locked` locked the row but handed a session that had already loaded the lead its
    cached attributes (no `populate_existing`), so the append was made to the old message and overwrote a note
    another request committed in between. The session here holds the lead it loaded, as a caller would."""
    from sqlalchemy import func, select

    from app.models import MarketingLead

    with engine.begin() as c:
        c.execute(text("INSERT INTO marketing_leads (id, email, source, message, status, created_at) "
                       "VALUES (gen_random_uuid(), :e, 'contact', 'first', 'new', now())"), {"e": EMAIL})
    db = SessionLocal()
    try:
        held = db.execute(select(MarketingLead).where(func.lower(MarketingLead.email) == EMAIL)).scalars().one()
        assert held.message == "first"
        with engine.begin() as c:                  # another request's note, committed after the load
            c.execute(text("UPDATE marketing_leads SET message = message || E'\\n\\n--- support ---\\nsecond' "
                           "WHERE lower(email) = :e"), {"e": EMAIL})
        leads.upsert_lead(db, BackgroundTasks(), LeadRequest(email=EMAIL, source="enterprise", subject="sales",
                                                             message="third"))
        assert held.message.endswith("third")
    finally:
        db.close()
    _, message = _lead()
    assert "first" in message and "second" in message and "third" in message, message
