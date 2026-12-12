"""S1 (cutover-security) · a refused old-app handoff keeps a tripwire, at most one email a day.

D5 refuses the org-key handoff of a desktop app older than 1.18.0 when the sign-in needs the emailed code, and sends
nothing. Before D5 each such try emailed the admin, and that email was the one sign that someone held the workspace's
SDK key and was trying it; after D5 a stolen key could poll unseen until an MFA-off admin's fresh password sign-in let
a codeless session open. The owner amended D5 on 2026-10-07 (`foxy-extras/done/cutover-security.md`):

* the day's first refused try stages an email for every active admin of the workspace, and no other try that day
  does; the worker's sweep sends them, and a failed send is tried again (rework 1 SR4); the request sends nothing;
* the sign-in history gains one failed row per address a day (SR11), whose `attempts` counts that address's tries
  and whose `last_attempt_at` is the latest (SR2); the staff views sum the tries;
* the dashboard shows the workspace's admins how many tries were refused since one of them last dismissed it;
* minting is limited per workspace, sized for a team (SR7); refused redeems are counted up to a per-workspace limit,
  and past it still get the old-app sentence;
* the record is scoped to the workspace, so it works under a login role without BYPASSRLS (SR5).

Driven through the public endpoints, except SR5's record, which runs as `foxy_app`. Brevo is stubbed and every email
recorded; the admin's `mfa_enabled` is set straight in the database, which is one of the three ways a code is required
(test_handoff_old_app.py).
"""

from __future__ import annotations

import os
import secrets
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import bcrypt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select, text
from sqlalchemy.orm import Session
from sqlalchemy.pool import NullPool
from starlette.requests import Request

from app import handoff_refusals, mfa, user_notifications
from app.auth import current_pepper_id, hash_key
from app.config import get_settings
from app.db import SessionLocal, engine
from app.main import app
from app.models import AccountAction, ApiKey, HandoffRefusal, LoginEvent, Notification, User
from app.routers import auth_human
from app.routers import logs as logs_router

BACKEND = Path(__file__).resolve().parents[2]
CODE = "135790"
KIND = user_notifications.HANDOFF_REFUSED_KIND
_t = datetime.fromisoformat          # an API time, compared as a time: two renderings may carry different offsets


def _mail(monkeypatch, fail_first: int = 0) -> list:
    """Record every email; the first `fail_first` sends fail, as a mail outage would."""
    sent: list = []
    failures = {"left": fail_first}

    def send(**kw):
        if failures["left"]:
            failures["left"] -= 1
            return False
        sent.append(kw)
        return True

    monkeypatch.setattr(mfa.email, "send_email", send)
    monkeypatch.setattr(mfa, "new_otp", lambda: CODE)
    return sent


def _tripwires(sent, to=None) -> list:
    return [m for m in sent
            if m["subject"] == user_notifications.HANDOFF_REFUSED_SUBJECT and (to is None or m["to"] == to)]


def _codes(sent) -> list:
    return [m for m in sent if m["subject"] != user_notifications.HANDOFF_REFUSED_SUBJECT]


def _sweep(now=None) -> int:
    """One drain tick: it sends at most one tripwire."""
    db = SessionLocal()
    try:
        return user_notifications.send_handoff_refused_alerts(db, now=now)
    finally:
        db.close()


def _drain(now=None) -> int:
    """Ticks until one sends nothing."""
    total = 0
    for _ in range(50):
        n = _sweep(now=now)
        total += n
        if not n:
            return total
    return total


def _markers(org) -> list:
    db = SessionLocal()
    try:
        rows = db.execute(select(Notification).where(Notification.org_id == uuid.UUID(org["org_id"]),
                                                     Notification.kind == KIND)
                          .order_by(Notification.created_at)).scalars().all()
        emails = {u.id: u.email for u in db.execute(select(User)).scalars()}
        return [(emails.get(n.user_id), n.target_type) for n in rows]
    finally:
        db.close()


def _code_required(org) -> None:
    """MFA on for the admin. A test that needs the admin's session signs in first: the session it holds stays
    valid, and every handoff after this needs the code."""
    db = SessionLocal()
    try:
        db.execute(select(User).where(User.email == org["admin_email"])).scalars().one().mfa_enabled = True
        db.commit()
    finally:
        db.close()


def _add_user(org, email, role, disabled=False) -> None:
    db = SessionLocal()
    try:
        db.add(User(org_id=uuid.UUID(org["org_id"]), email=email, role=role, disabled=disabled,
                    password_hash=bcrypt.hashpw(b"memberpass123", bcrypt.gensalt()).decode()))
        db.commit()
    finally:
        db.close()


def _mint(client, org, headers=None) -> str:
    r = client.post("/v1/auth/handoff", headers=headers or org["auth"])
    assert r.status_code == 200, r.text
    return r.json()["token"]


def _refuse(token, address="198.51.100.7"):
    """An old app's first redeem: no code key, no marker. Each address is a client of its own."""
    return TestClient(app, client=(address, 50000)).post("/v1/auth/handoff/redeem", json={"token": token})


def _failed_rows(org) -> list:
    db = SessionLocal()
    try:
        return [(e.success, e.attempts) for e in db.execute(
            select(LoginEvent).where(LoginEvent.org_id == uuid.UUID(org["org_id"]))
            .order_by(LoginEvent.created_at)).scalars()]
    finally:
        db.close()


def _state(org) -> HandoffRefusal | None:
    db = SessionLocal()
    try:
        return db.get(HandoffRefusal, uuid.UUID(org["org_id"]))
    finally:
        db.close()


def _age_window(org, by: timedelta, sent_too: bool = False) -> None:
    """Move the workspace's email window back by `by`; with `sent_too`, its sent emails' time as well."""
    with engine.begin() as conn:
        conn.execute(text("UPDATE handoff_refusals SET window_started_at = window_started_at - :by "
                          "WHERE org_id = :o"), {"by": by, "o": org["org_id"]})
        if sent_too:
            conn.execute(text("UPDATE notifications SET claimed_at = claimed_at - :by "
                              "WHERE org_id = :o AND kind = :k AND target_type = 'email_sent'"),
                         {"by": by, "o": org["org_id"], "k": KIND})


def _age_rows(org, by: timedelta) -> None:
    """Move the workspace's sign-in rows back by `by`, as a day passing does."""
    with engine.begin() as conn:
        conn.execute(text("UPDATE login_events SET created_at = created_at - :by, "
                          "last_attempt_at = last_attempt_at - :by WHERE org_id = :o"),
                     {"by": by, "o": org["org_id"]})


def _a_minute_on() -> None:
    """The in-memory limiter's window, passed: what the suite's other per-minute tests do."""
    logs_router.limiter.reset()


# -- the migration ---------------------------------------------------------------------------------------------


def test_0090_revises_0089():
    # 0090 was the head until 0091 (#564); test_staff_grant_migration.py pins the head now.
    src = next((BACKEND / "migrations" / "versions").glob("0090_*.py")).read_text(encoding="utf-8")
    assert 'down_revision = "0089"' in src
    assert "from app" not in src and "import app" not in src, "a migration imports nothing from app.*"


def test_an_older_image_that_never_names_the_new_columns_still_inserts_a_sign_in():
    """`attempts` has a server default and `last_attempt_at` is nullable, so production's 8e6a083 code (which maps
    neither) keeps writing sign-ins on a database at 0090: the rollback rule test_rollback_to_8e6a083_schema.py holds."""
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO login_events (id, email, success) VALUES (:i, 'old@image.test', false)"),
                     {"i": uuid.uuid4()})
        assert conn.execute(text("SELECT attempts, last_attempt_at FROM login_events "
                                 "WHERE email = 'old@image.test'")).one() == (1, None)


# -- the email: at most once a day, through the outbox, claimed and backed off (rework 1 SR4, rework 2 SR8) -------


def test_the_request_sends_nothing_and_stages_one_email_per_admin_once_a_day(make_org, client, monkeypatch):
    sent = _mail(monkeypatch)
    org = make_org()
    _code_required(org)
    token = _mint(client, org)

    first, second = _refuse(token), _refuse(token)

    for r in (first, second):
        assert (r.status_code, r.json().get("detail")) == (401, auth_human.HANDOFF_OLD_APP_DETAIL), r.text
    assert sent == [], "SR4: a send ran inline in the request"
    assert _markers(org) == [(org["admin_email"], user_notifications.EMAIL_PENDING)]

    assert _sweep() == 1 and _sweep() == 0
    assert len(_tripwires(sent, org["admin_email"])) == 1, sent
    assert _codes(sent) == [], "a code went out for an app that cannot use one"
    body = _tripwires(sent)[0]["text"]
    assert "Regenerate API key" in body and "at most once a day" in body, body
    assert _markers(org) == [(org["admin_email"], user_notifications.EMAIL_SENT)]


def test_the_email_goes_to_every_active_admin_and_no_one_else(make_org, client, monkeypatch):
    sent = _mail(monkeypatch)
    org = make_org()
    _code_required(org)
    _add_user(org, "second-admin@test.dev", "admin")
    _add_user(org, "member@test.dev", "member")
    _add_user(org, "gone-admin@test.dev", "admin", disabled=True)

    assert _refuse(_mint(client, org)).status_code == 401
    _drain()

    assert sorted(m["to"] for m in _tripwires(sent)) == sorted([org["admin_email"], "second-admin@test.dev"])


def test_a_send_that_timed_out_is_not_resent_before_its_backoff(make_org, client, monkeypatch):
    """SR8 · a provider that takes the POST and answers after the timeout is a failed try (send_email returns False
    then). The marker waits its gap (1 minute after the first try), however many drain ticks run meanwhile."""
    calls: list = []

    def send(**kw):
        calls.append(kw["to"])
        return len(calls) > 1                 # the first send "times out"

    monkeypatch.setattr(mfa.email, "send_email", send)
    org = make_org()
    _code_required(org)
    assert _refuse(_mint(client, org)).status_code == 401
    t0 = datetime.now(timezone.utc)

    assert _sweep(now=t0) == 0
    for seconds in (5, 10, 30, 59):
        assert _sweep(now=t0 + timedelta(seconds=seconds)) == 0
    assert len(calls) == 1, f"resent inside its backoff: {calls}"
    assert _sweep(now=t0 + timedelta(seconds=61)) == 1
    assert len(calls) == 2 and _markers(org) == [(org["admin_email"], user_notifications.EMAIL_SENT)]


def test_a_failing_send_backs_off_and_is_given_up_after_its_capped_tries(make_org, client, monkeypatch):
    """Five tries, 1, 5, 30 and 120 minutes apart, then `email_failed`, which the staff console counts and can
    resend. Never a retry every tick."""
    calls: list = []
    monkeypatch.setattr(mfa.email, "send_email", lambda **kw: (calls.append(kw), False)[1])
    org = make_org()
    _code_required(org)
    assert _refuse(_mint(client, org)).status_code == 401
    t = datetime.now(timezone.utc)

    _sweep(now=t)
    for gap in user_notifications.HANDOFF_ALERT_GAPS:
        assert _sweep(now=t + gap - timedelta(seconds=1)) == 0 and _markers(org)[0][1] == "email_pending"
        t = t + gap + timedelta(seconds=1)
        _sweep(now=t)
    assert len(calls) == user_notifications.HANDOFF_ALERT_TRIES == 5
    assert _markers(org) == [(org["admin_email"], user_notifications.EMAIL_FAILED)]
    _sweep(now=t + timedelta(days=1))
    assert len(calls) == 5, "a failed marker was tried again"


def test_a_drain_skips_a_marker_another_worker_is_claiming(make_org, client, monkeypatch):
    """SR8 · the claim runs under FOR UPDATE SKIP LOCKED. While another worker holds the marker in its claim, a drain
    passes it by at once: it neither waits for that worker nor sends. Once that claim is over, the marker goes once."""
    sent = _mail(monkeypatch)
    org = make_org()
    _code_required(org)
    assert _refuse(_mint(client, org)).status_code == 401
    results: list = []
    drain = threading.Thread(target=lambda: results.append(_sweep()))

    with engine.connect() as other:
        held = other.begin()
        other.execute(text("SELECT id FROM notifications WHERE org_id = :o AND kind = :k FOR UPDATE"),
                      {"o": org["org_id"], "k": KIND})
        drain.start()
        drain.join(timeout=5)
        waited = drain.is_alive()
        held.rollback()
    drain.join()

    assert not waited, "the drain waited on a marker another worker was claiming"
    assert results == [0] and _tripwires(sent) == [], (results, sent)
    assert _sweep() == 1 and len(_tripwires(sent, org["admin_email"])) == 1


def test_a_drain_during_another_drains_send_leaves_that_claim_alone(make_org, client, monkeypatch):
    """SR8 · the claim commits before the send and holds the marker for HANDOFF_CLAIM_HOLD, so a drain that runs
    while that send is in flight finds nothing due: it sends no second copy and does not close the claim as stale."""
    calls: list = []
    during: list = []

    def send(**kw):
        calls.append(kw["to"])
        if len(calls) == 1:
            during.append((_sweep(), _markers(org)))       # a second worker's tick, mid-send
        return True

    monkeypatch.setattr(mfa.email, "send_email", send)
    org = make_org()
    _code_required(org)
    assert _refuse(_mint(client, org)).status_code == 401

    assert _sweep() == 1
    assert len(calls) == 1, calls
    assert during == [(0, [(org["admin_email"], user_notifications.EMAIL_PENDING)])], during
    assert _markers(org) == [(org["admin_email"], user_notifications.EMAIL_SENT)]


def test_a_claim_that_never_settled_is_closed_never_sent_again(make_org, client, monkeypatch):
    """A worker that stopped between the send and the flip leaves its marker claimed. The next sweep cannot tell
    whether that send went, so it never sends it again: `email_failed`, which the console shows and can resend."""
    calls = _mail(monkeypatch)
    org = make_org()
    _code_required(org)
    assert _refuse(_mint(client, org)).status_code == 401
    with engine.begin() as conn:
        conn.execute(text("UPDATE notifications SET send_tries = 1, claimed_at = now() - interval '11 minutes', "
                          "next_send_at = now() - interval '1 minute' WHERE org_id = :o AND kind = :k"),
                     {"o": org["org_id"], "k": KIND})

    assert _sweep() == 0 and calls == []
    assert _markers(org) == [(org["admin_email"], user_notifications.EMAIL_FAILED)]


def test_250_failing_markers_do_not_block_a_fresh_one(make_org, client, monkeypatch):
    """SR8 · the probe takes untried markers first, and a tick sends one, so a day of failures can neither hide a
    fresh tripwire nor hold the shared loop for more than one send."""
    sent = _mail(monkeypatch)
    stale, org = make_org(), make_org()
    with engine.begin() as conn:
        admin_id = conn.execute(text("SELECT id FROM users WHERE email = :e"), {"e": stale["admin_email"]}).scalar()
        for n in range(250):
            conn.execute(text(
                "INSERT INTO notifications (id, org_id, user_id, kind, title, body, level, target_type, target_id, "
                "send_tries, next_send_at, created_at) VALUES (:i, :o, :u, :k, 't', 'b', 'warning', 'email_pending', "
                "'w', :tries, now() - interval '1 minute', now() - make_interval(mins => :age))"),
                {"i": uuid.uuid4(), "o": stale["org_id"], "u": admin_id, "k": KIND, "tries": 1 + n % 4,
                 "age": 300 - n})
    _code_required(org)
    assert _refuse(_mint(client, org)).status_code == 401

    assert _sweep() == 1
    assert [m["to"] for m in sent] == [org["admin_email"]], "the fresh tripwire waited behind the failing ones"


def test_an_outage_spanning_two_windows_sends_once(make_org, client, monkeypatch):
    """The first window's email has not gone when the next window opens: the next window closes it as failed and
    stages its own, so when the outage ends one email goes, not two."""
    sent = _mail(monkeypatch, fail_first=1)
    org = make_org()
    _code_required(org)
    token = _mint(client, org)
    assert _refuse(token).status_code == 401
    assert _sweep() == 0                                          # the outage: try 1 fails
    _age_window(org, timedelta(hours=24, minutes=1))

    assert _refuse(token).status_code == 401                      # the next day's window
    assert _markers(org) == [(org["admin_email"], user_notifications.EMAIL_FAILED),
                             (org["admin_email"], user_notifications.EMAIL_PENDING)]
    _drain(now=datetime.now(timezone.utc) + timedelta(hours=3))   # the outage is over
    assert len(_tripwires(sent)) == 1, sent


def test_no_second_email_inside_24_hours_of_the_last_one_across_windows(make_org, client, monkeypatch):
    """A window opens 24 hours after the last one, but the last email went later than its window opened (a retry):
    the next window stages nothing until 24 hours after that email, and opens then."""
    sent = _mail(monkeypatch)
    org = make_org()
    _code_required(org)
    token = _mint(client, org)
    assert _refuse(token).status_code == 401 and _sweep() == 1
    _age_window(org, timedelta(hours=25))
    with engine.begin() as conn:                                  # the email went 22 hours ago, by a retry
        conn.execute(text("UPDATE notifications SET claimed_at = now() - interval '22 hours' "
                          "WHERE org_id = :o AND kind = :k"), {"o": org["org_id"], "k": KIND})

    assert _refuse(token).status_code == 401
    assert len(_markers(org)) == 1, "a second email inside 24 hours of the last"
    with engine.begin() as conn:
        conn.execute(text("UPDATE notifications SET claimed_at = now() - interval '25 hours' "
                          "WHERE org_id = :o AND kind = :k"), {"o": org["org_id"], "k": KIND})
    assert _refuse(token).status_code == 401
    assert len(_markers(org)) == 2 and _drain() == 1 and len(_tripwires(sent)) == 2


def test_after_24_hours_the_next_refusal_stages_again_and_opens_new_rows(make_org, client, monkeypatch):
    sent = _mail(monkeypatch)
    org = make_org()
    _code_required(org)
    token = _mint(client, org)
    assert _refuse(token).status_code == 401 and _drain() == 1
    _age_window(org, timedelta(hours=23, minutes=59), sent_too=True)
    _age_rows(org, timedelta(hours=23, minutes=59))
    assert _refuse(token).status_code == 401
    assert len(_markers(org)) == 1, "a second email inside the day"

    _age_window(org, timedelta(minutes=2), sent_too=True)
    _age_rows(org, timedelta(minutes=2))
    assert _refuse(token).status_code == 401

    assert len(_markers(org)) == 2 and _drain() == 1
    assert len(_tripwires(sent)) == 2, sent
    assert _failed_rows(org) == [(False, 2), (False, 1)], _failed_rows(org)


# -- SR10: who sees the tripwire, and what happens when it fails ----------------------------------------------------


def test_a_member_never_lists_reads_or_clears_the_tripwire(make_org, client, login, monkeypatch):
    _mail(monkeypatch)
    org = make_org(access="demo")
    _add_user(org, "member@test.dev", "member")
    member = login("member@test.dev", "memberpass123", with_step_up=False)
    admin = login(org["admin_email"], org["admin_password"])
    _code_required(org)
    assert _refuse(_mint(client, org)).status_code == 401

    kinds = lambda c: [n["kind"] for n in c.get("/v1/notifications").json()["items"]]  # noqa: E731
    assert KIND not in kinds(member) and member.get("/v1/notifications?kind=" + KIND).json()["total"] == 0
    assert KIND in kinds(admin)
    (row,) = [n for n in admin.get("/v1/notifications").json()["items"] if n["kind"] == KIND]
    assert member.post(f"/v1/notifications/{row['id']}/read").status_code == 404

    assert member.post("/v1/notifications/read-all").status_code == 200
    (row,) = [n for n in admin.get("/v1/notifications").json()["items"] if n["kind"] == KIND]
    assert row["read"] is False, "a member's mark-all-read cleared the admins' tripwire"


def test_a_failed_tripwire_is_counted_on_the_console_and_resent_with_one_more_try(
        make_org, client, make_staff, staff_login, monkeypatch):
    calls: list = []
    monkeypatch.setattr(mfa.email, "send_email", lambda **kw: (calls.append(kw), False)[1])
    org = make_org()
    _code_required(org)
    assert _refuse(_mint(client, org)).status_code == 401
    with engine.begin() as conn:
        conn.execute(text("UPDATE notifications SET target_type = 'email_failed', send_tries = 5 "
                          "WHERE org_id = :o AND kind = :k"), {"o": org["org_id"], "k": KIND})
    staff = make_staff(role="operator")
    console = staff_login(staff["email"], staff["password"])

    d = console.get("/admin/v1/health/email-failures?days=1").json()
    assert d["total"] == 1 and d["items"][-1]["customer"] == 1, d
    day = d["items"][-1]["day"]
    assert console.post(f"/admin/v1/health/email-failures/resend?day={day}").json()["restaged"] == 1

    _sweep()
    _sweep(now=datetime.now(timezone.utc) + timedelta(hours=3))
    tries = [c for c in calls if c["subject"] == user_notifications.HANDOFF_REFUSED_SUBJECT]
    assert len(tries) == 1, "a resend is exactly one more try, not another five"
    assert _markers(org) == [(org["admin_email"], user_notifications.EMAIL_FAILED)]


def test_with_notifications_off_a_refusal_stages_nothing_and_does_not_spend_the_window(
        make_org, client, monkeypatch):
    """SR10, the choice: nothing is staged and the window stays shut, so the first refusal after the switch comes
    back on opens it and stages the day's email."""
    _mail(monkeypatch)
    org = make_org()
    _code_required(org)
    token = _mint(client, org)
    monkeypatch.setattr(get_settings(), "user_notifications_enabled", False)
    assert _refuse(token).status_code == 401
    assert _markers(org) == [] and _state(org).window_started_at is None and _state(org).unseen == 1

    monkeypatch.setattr(get_settings(), "user_notifications_enabled", True)
    assert _refuse(token).status_code == 401
    assert _markers(org) == [(org["admin_email"], user_notifications.EMAIL_PENDING)]
    assert _state(org).window_started_at is not None and _state(org).unseen == 2


# -- SR11: one row per workspace and address a day ------------------------------------------------------------------


def test_tries_from_three_addresses_give_three_rows_and_one_email(make_org, client, monkeypatch):
    sent = _mail(monkeypatch)
    org = make_org()
    _code_required(org)
    token = _mint(client, org)
    for address, tries in (("203.0.113.10", 2), ("203.0.113.20", 3), ("198.51.100.30", 1)):
        for _ in range(tries):
            assert _refuse(token, address=address).status_code == 401

    db = SessionLocal()
    try:
        rows = db.execute(select(LoginEvent.ip_class, LoginEvent.attempts).where(
            LoginEvent.org_id == uuid.UUID(org["org_id"])).order_by(LoginEvent.created_at)).all()
    finally:
        db.close()
    assert [(c, a) for c, a in rows] == [("203.0.113.0/24", 2), ("203.0.113.0/24", 3), ("198.51.100.0/24", 1)], rows
    assert _drain() == 1 and len(_tripwires(sent)) == 1
    assert _state(org).unseen == 6


def test_a_refused_row_carries_its_latest_try_from_the_first_and_others_never_do(make_org, client, monkeypatch):
    """SR12 · `last_attempt_at` is set on every row a refusal writes, a one-try row included, and on no row any other
    path writes: the model, the migration and the comments say so."""
    _mail(monkeypatch)
    org = make_org()
    assert client.post("/v1/auth/login", json={"email": org["admin_email"], "password": "wrong"}).status_code == 401
    _code_required(org)
    assert _refuse(_mint(client, org)).status_code == 401
    db = SessionLocal()
    try:
        rows = db.execute(select(LoginEvent.attempts, LoginEvent.last_attempt_at).where(
            LoginEvent.org_id == uuid.UUID(org["org_id"])).order_by(LoginEvent.created_at)).all()
    finally:
        db.close()
    assert [(a, last is not None) for a, last in rows] == [(1, False), (1, True)], rows


# -- the sign-in history: one row, not N; read by its latest try ---------------------------------------------------


def test_the_history_gains_one_row_with_a_count_not_one_row_per_try(make_org, client, login, monkeypatch):
    _mail(monkeypatch)
    org = make_org()
    admin = login(org["admin_email"], org["admin_password"])
    _code_required(org)
    token = _mint(client, org)
    signed_in = _failed_rows(org)

    for _ in range(5):
        assert _refuse(token, address="198.51.100.10").status_code == 401

    assert _failed_rows(org)[len(signed_in):] == [(False, 5)], _failed_rows(org)
    failed = [e for e in admin.get("/v1/auth/login-history").json() if not e["success"]]
    assert [(e["email"], e["attempts"]) for e in failed] == [(org["admin_email"], 5)], failed
    assert failed[0]["last_at"] and _t(failed[0]["last_at"]) >= _t(failed[0]["created_at"])


def test_a_folded_row_is_listed_by_its_latest_try(make_org, client, login, monkeypatch):
    """SR2 · refused at t0, a password sign-in at t1, refused again at t2: the folded row is the newest."""
    _mail(monkeypatch)
    org = make_org()
    _code_required(org)
    token = _mint(client, org)
    assert _refuse(token).status_code == 401                      # t0: the folded row opens
    db = SessionLocal()
    try:
        db.execute(select(User).where(User.email == org["admin_email"])).scalars().one().mfa_enabled = False
        db.commit()
    finally:
        db.close()
    admin = login(org["admin_email"], org["admin_password"])      # t1: a successful sign-in, its own row
    _code_required(org)
    assert _refuse(token).status_code == 401                      # t2: folded into the t0 row

    rows = admin.get("/v1/auth/login-history").json()
    assert (rows[0]["success"], rows[0]["attempts"]) == (False, 2), rows
    assert _t(rows[0]["created_at"]) < _t(rows[1]["created_at"]) <= _t(rows[0]["last_at"]), rows


def test_the_staff_watchlist_counts_a_refused_key_by_its_tries(make_org, client, make_staff, staff_login,
                                                                monkeypatch):
    """SR2 · fourteen refused tries in a day put that email on the watchlist (five or more failures in 24 hours),
    though they are one row. The offenders and networks views count the same fourteen."""
    _mail(monkeypatch)
    org = make_org()
    _code_required(org)
    token = _mint(client, org)
    for n in range(14):
        if n == 10:
            _a_minute_on()                                        # the counted refusals are 10 a minute
        assert _refuse(token, address="203.0.113.77").status_code == 401
    assert _failed_rows(org) == [(False, 14)]

    staff = make_staff(role="viewer")
    d = staff_login(staff["email"], staff["password"], with_step_up=False).get(
        "/admin/v1/security/logins?days=7").json()

    assert [(w["email"], w["failed_24h"]) for w in d["watchlist"]] == [(org["admin_email"], 14)], d["watchlist"]
    assert [o["failed"] for o in d["top_offenders"]] == [14], d["top_offenders"]
    assert [n["failed"] for n in d["top_networks"]] == [14], d["top_networks"]
    assert sum(day["failed"] for day in d["series"]) == 14, d["series"]
    (folded,) = [x for x in d["recent"] if not x["success"]]
    assert folded["attempts"] == 14 and _t(folded["last_at"]) >= _t(folded["at"]), folded
    assert d["watchlist"][0]["last_at"] == folded["last_at"]


# -- the dashboard notice --------------------------------------------------------------------------------------


def test_the_notice_counts_the_tries_until_an_admin_dismisses_it(make_org, client, login, monkeypatch):
    _mail(monkeypatch)
    org = make_org()
    admin = login(org["admin_email"], org["admin_password"])
    _code_required(org)
    assert admin.get("/v1/auth/handoff-refusals").json() == {"count": 0, "last_at": None}
    token = _mint(client, org)

    for _ in range(3):
        assert _refuse(token).status_code == 401

    notice = admin.get("/v1/auth/handoff-refusals").json()
    assert notice["count"] == 3, notice
    assert abs(datetime.fromisoformat(notice["last_at"]) - datetime.now(timezone.utc)) < timedelta(minutes=1)

    assert admin.post("/v1/auth/handoff-refusals/dismiss").status_code == 200
    assert admin.get("/v1/auth/handoff-refusals").json() == {"count": 0, "last_at": None}
    assert _refuse(token).status_code == 401
    assert admin.get("/v1/auth/handoff-refusals").json()["count"] == 1
    assert (False, 4) in _failed_rows(org), "dismissing the notice is not deleting the history"


def test_the_notice_is_for_admins_and_its_dismissal_is_audited(make_org, client, login, monkeypatch):
    _mail(monkeypatch)
    org = make_org()
    _add_user(org, "member@test.dev", "member")
    member = login("member@test.dev", "memberpass123", with_step_up=False)
    admin = login(org["admin_email"], org["admin_password"])
    _code_required(org)
    assert member.get("/v1/auth/handoff-refusals").status_code == 403
    assert member.post("/v1/auth/handoff-refusals/dismiss").status_code == 403

    assert _refuse(_mint(client, org)).status_code == 401
    assert admin.post("/v1/auth/handoff-refusals/dismiss").status_code == 200

    db = SessionLocal()
    try:
        rows = db.execute(select(AccountAction).where(
            AccountAction.org_id == uuid.UUID(org["org_id"]),
            AccountAction.action == "security.handoff_notice_dismiss")).scalars().all()
        assert [(r.actor_email, r.detail) for r in rows] == [(org["admin_email"], {"count": 1})]
    finally:
        db.close()


def test_one_workspaces_notice_never_counts_anothers_tries(make_org, client, login, monkeypatch):
    _mail(monkeypatch)
    probed, quiet = make_org(), make_org()
    _code_required(probed)
    assert _refuse(_mint(client, probed)).status_code == 401
    assert login(quiet["admin_email"], quiet["admin_password"]).get(
        "/v1/auth/handoff-refusals").json() == {"count": 0, "last_at": None}


# -- the limits ------------------------------------------------------------------------------------------------


def test_the_limiter_refuses_the_121st_redeem_in_a_minute_whatever_header_each_call_sends(client):
    """The redeem's limit counts by the client address, so a fresh junk `Authorization` per call (which used to be a
    fresh bucket per call) changes nothing. #485 · 120 a minute, not 30: an office behind one address redeems many
    desktops' tokens, and a token is 256 random bits alive for two minutes, so the limit guards nothing a guesser could
    reach; the refused writes are bounded per workspace (`HANDOFF_REFUSED_PER_ORG`)."""
    statuses = [client.post("/v1/auth/handoff/redeem", json={"token": secrets.token_urlsafe(16)},
                            headers={"Authorization": f"Bearer junk-{n}"}).status_code for n in range(121)]
    assert statuses[:120] == [401] * 120, statuses
    assert statuses[120] == 429, statuses
    assert auth_human.HANDOFF_REDEEM_RATE == "120/minute"


def _second_key(org) -> dict:
    key = "foxy_sk_" + uuid.uuid4().hex + uuid.uuid4().hex[:16]
    db = SessionLocal()
    try:
        db.add(ApiKey(org_id=uuid.UUID(org["org_id"]), name="second", key_hash=hash_key(key),
                      key_prefix=key[:11] + "…" + key[-4:], status="active", pepper_id=current_pepper_id()))
        db.commit()
    finally:
        db.close()
    return {"Authorization": f"Bearer {key}"}


def test_a_team_minting_in_one_minute_is_never_held(make_org, client):
    """SR7 · twenty dashboards opened in the same minute, from two of the workspace's keys, all mint."""
    org = make_org()
    keys = [org["auth"], _second_key(org)]
    statuses = [client.post("/v1/auth/handoff", headers=keys[n % 2]).status_code for n in range(20)]
    assert statuses == [200] * 20, statuses


def test_minting_is_limited_per_workspace_whichever_of_its_keys_asks(make_org, client):
    org, other = make_org(), make_org()
    keys = [org["auth"], _second_key(org)]
    assert auth_human.HANDOFF_MINT_RATE == "60/minute"

    statuses = [client.post("/v1/auth/handoff", headers=keys[n % 2]).status_code for n in range(61)]

    assert statuses == [200] * 60 + [429], statuses
    assert client.post("/v1/auth/handoff", headers=other["auth"]).status_code == 200, "another workspace was held"


def test_past_the_workspace_limit_an_old_app_still_reads_update_the_app(make_org, client, monkeypatch):
    """SR7 · one token, left unspent by each refusal, from eleven addresses. Each is far inside its own 30/minute;
    the workspace's tenth counted refusal in the minute is its last counted one. The eleventh is still refused with
    the sentence an old app shows whole (never slowapi's bare "Rate limit exceeded"), and is not written down.
    Rework 2 SR11: each address has its own row."""
    _mail(monkeypatch)
    org = make_org()
    _code_required(org)
    token = _mint(client, org)

    answers = [_refuse(token, address=f"203.0.113.{n + 1}") for n in range(11)]

    assert [(r.status_code, r.json().get("detail")) for r in answers] == \
        [(401, auth_human.HANDOFF_OLD_APP_DETAIL)] * 11, [r.text for r in answers]
    assert _failed_rows(org) == [(False, 1)] * 10, "one row per address (SR11), ten counted, the eleventh not"
    assert _state(org).unseen == 10


# -- SR5: the record under a login role without BYPASSRLS --------------------------------------------------------


def test_the_record_works_under_a_login_role_without_bypassrls(make_org, monkeypatch):
    """`handoff_refusals` and `notifications` are FORCE-RLS tables. The record scopes the workspace first, as
    `_establish_session` does, so a login role that cannot bypass RLS still writes the count, the history row and
    the staged email. Run on connections of their own (no pool) that START as `foxy_app` (the `role` setting in the
    connection's options), which is neither a superuser nor BYPASSRLS, so every transaction the record opens runs as
    that role. The premise is checked, not assumed: a first cut set the role and committed, and the pool-less
    session's next transaction opened a fresh connection as the superuser, so the test passed with the scoping
    removed."""
    _mail(monkeypatch)
    org = make_org()
    with engine.connect() as conn:
        assert conn.execute(text("SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = 'foxy_app'")
                            ).one() == (False, False)
    confined = create_engine(os.environ["DATABASE_URL"], poolclass=NullPool,
                             connect_args={"options": "-c role=foxy_app"})
    request = Request({"type": "http", "method": "POST", "path": "/v1/auth/handoff/redeem", "query_string": b"",
                       "headers": [(b"user-agent", b"Foxy desktop 1.11.0")], "client": ("198.51.100.9", 4242)})
    try:
        with Session(confined) as db:
            assert db.execute(text("SELECT current_user")).scalar_one() == "foxy_app"
            db.commit()
            assert db.execute(text("SELECT current_user")).scalar_one() == "foxy_app", "a new transaction left the role"
            user = db.execute(select(User).where(User.email == org["admin_email"])).scalars().one()
            assert handoff_refusals.record(db, request, user, datetime.now(timezone.utc)) is True
    finally:
        confined.dispose()

    assert _state(org).unseen == 1
    assert _failed_rows(org) == [(False, 1)]
    assert _markers(org) == [(org["admin_email"], user_notifications.EMAIL_PENDING)]


# -- SR12: the staff readers read a folded row by its latest try, through the created_at index -------------------


def _seed_logins(conn, n_recent: int) -> None:
    for n in range(n_recent):
        conn.execute(text("INSERT INTO login_events (id, email, success, created_at) "
                          "VALUES (:i, :e, false, now() - make_interval(mins => :m))"),
                     {"i": uuid.uuid4(), "e": f"guess{n}@test.dev", "m": 60 + n})


def test_the_staff_recent_feed_lists_a_folded_row_by_its_latest_try(make_staff, staff_login):
    """Sixty newer one-try rows, and one folded row begun 23 hours ago whose latest try is now: it heads the feed.
    The feed reads only rows begun within a fold window of the 50th newest, which cannot drop it."""
    with engine.begin() as conn:
        _seed_logins(conn, 60)
        conn.execute(text("INSERT INTO login_events (id, email, success, attempts, created_at, last_attempt_at) "
                          "VALUES (:i, 'folded@test.dev', false, 9, now() - interval '23 hours', now())"),
                     {"i": uuid.uuid4()})
    staff = make_staff(role="viewer")
    d = staff_login(staff["email"], staff["password"], with_step_up=False).get(
        "/admin/v1/security/logins?days=1").json()
    assert len(d["recent"]) == 50
    assert (d["recent"][0]["email"], d["recent"][0]["attempts"]) == ("folded@test.dev", 9), d["recent"][:2]


def test_the_index_bound_never_drops_a_row_whose_latest_try_is_in_the_window(make_staff, staff_login):
    """A row begun 25 hours ago (outside a 24-hour window by its first try) whose latest try came 90 minutes ago
    belongs on the 24-hour watchlist: `created_at >= since - <fold window>` keeps it, `created_at >= since` would
    not."""
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO login_events (id, email, success, attempts, created_at, last_attempt_at) "
                          "VALUES (:i, 'late@test.dev', false, 9, now() - interval '25 hours', "
                          "now() - interval '90 minutes')"), {"i": uuid.uuid4()})
    staff = make_staff(role="viewer")
    d = staff_login(staff["email"], staff["password"], with_step_up=False).get(
        "/admin/v1/security/logins?days=1").json()
    assert [(w["email"], w["failed_24h"]) for w in d["watchlist"]] == [("late@test.dev", 9)], d["watchlist"]


def test_the_staff_queries_carry_a_created_at_bound_beside_the_coalesce():
    """The bound the index can use, so the security page stops scanning `login_events` whole."""
    from app.routers import admin_security
    since = datetime.now(timezone.utc)
    sql = [str(c.compile(compile_kwargs={"literal_binds": True})) for c in admin_security._since(since)]
    assert any(s.startswith("login_events.created_at >=") for s in sql), sql
    assert any("coalesce(login_events.last_attempt_at, login_events.created_at) >=" in s for s in sql), sql


def test_the_export_says_the_days_emails_were_staged_not_sent():
    from app.routers.account import EXPORT_EXCLUSIONS
    reason = EXPORT_EXCLUSIONS["handoff_refusals"]
    assert "staged" in reason and "email went" not in reason, reason


def test_the_security_pages_daily_series_filters_on_the_column_itself():
    """#485 4a · the day series filtered on `CAST(timezone('UTC', created_at) AS DATE)`, which no index serves, so
    the page read `login_events` whole. The filter is the column against the first day's UTC midnight: the same rows,
    and a bound the created_at index can use. The grouping still takes the day."""
    from datetime import date

    from app.routers import admin_security
    sql = str(admin_security._daily_series(date(2026, 10, 1)).compile(compile_kwargs={"literal_binds": True}))
    where = sql.split("WHERE", 1)[1].split("GROUP BY", 1)[0]
    assert where.strip().startswith("login_events.created_at >= '2026-10-01 00:00:00+00:00'"), where
    assert "CAST" not in where, where


# -- #485 · the tripwire's edges: a claim mid-stage, a stale claim, the claim's hold, many stale claims, the resend


def _admin_id(org, email: str | None = None):
    with engine.begin() as conn:
        return conn.execute(text("SELECT id FROM users WHERE email = :e"), {"e": email or org["admin_email"]}).scalar()


def _insert_markers(org, n: int, *, state: str, tries: int, claimed: str | None, due: str | None,
                    email: str | None = None) -> None:
    """`n` tripwire markers for the workspace's admin (or the admin `email`), written as the sweep leaves them (SQL
    intervals, relative to now; None for NULL)."""
    with engine.begin() as conn:
        admin_id = _admin_id(org, email)
        for _ in range(n):
            conn.execute(text(
                "INSERT INTO notifications (id, org_id, user_id, kind, title, body, level, target_type, target_id, "
                "send_tries, claimed_at, next_send_at) VALUES (:i, :o, :u, :k, 't', 'b', 'warning', :s, 'w', :tries, "
                + (f"now() - interval '{claimed}'" if claimed else "NULL") + ", "
                + (f"now() - interval '{due}'" if due else "NULL") + ")"),
                {"i": uuid.uuid4(), "o": org["org_id"], "u": admin_id, "k": KIND, "s": state, "tries": tries})


def _claim_from_another_worker(marker_id) -> bool:
    """A worker's claim (SR8's first transaction), on a connection of its own: it skips a marker someone holds."""
    with engine.begin() as other:
        row = other.execute(text("SELECT id FROM notifications WHERE id = :i AND target_type = 'email_pending' "
                                 "AND claimed_at IS NULL FOR UPDATE SKIP LOCKED"), {"i": marker_id}).first()
        if row is None:
            return False
        other.execute(text("UPDATE notifications SET send_tries = send_tries + 1, claimed_at = now(), "
                           "next_send_at = now() + interval '2 minutes' WHERE id = :i"), {"i": marker_id})
        return True


def test_a_claim_between_the_window_check_and_its_close_is_never_closed_and_sent_twice(make_org, client, monkeypatch):
    """#485 (i), the overlap forced: a worker claims the last window's pending marker right after the next window's
    first read of the markers. The stage holds those markers from that read on, so the worker skips it and the stage
    closes it and stages its own. Unlocked, the claim went through, the stage closed the claimed marker as failed and
    staged another, and the worker then settled the first as sent: two emails seconds apart."""
    _mail(monkeypatch)
    org = make_org()
    _code_required(org)
    assert _refuse(_mint(client, org)).status_code == 401
    with engine.begin() as conn:
        (marker_id,) = conn.execute(text("SELECT id FROM notifications WHERE org_id = :o AND kind = :k"),
                                    {"o": org["org_id"], "k": KIND}).scalars().all()
    db = SessionLocal()
    real, claimed = db.execute, []

    def execute(statement, *args, **kwargs):
        result = real(statement, *args, **kwargs)
        if not claimed and "notifications" in str(statement):
            claimed.append(_claim_from_another_worker(marker_id))
        return result
    monkeypatch.setattr(db, "execute", execute)
    try:
        staged = user_notifications.stage_handoff_refused_alerts(
            db, org_id=uuid.UUID(org["org_id"]), now=datetime.now(timezone.utc))
        db.commit()
    finally:
        db.close()

    assert claimed, "the overlap never ran"
    assert not (claimed[0] and staged), "the stage closed a marker a worker had claimed, and staged another"
    assert claimed == [False] and staged is True, (claimed, staged)
    assert _markers(org) == [(org["admin_email"], user_notifications.EMAIL_FAILED),
                             (org["admin_email"], user_notifications.EMAIL_PENDING)]


def test_a_claim_closed_as_stale_keeps_the_next_window_shut_for_24_hours(make_org, client, monkeypatch):
    """#485 (ii) · a claim that never settled may have sent its email. The sweep closes it as failed and never sends
    it again, and the 24-hour cap counts it as the email it may have been: the next window stages nothing until 24
    hours after that claim."""
    sent = _mail(monkeypatch)
    org = make_org()
    _code_required(org)
    token = _mint(client, org)
    assert _refuse(token).status_code == 401
    with engine.begin() as conn:            # claimed 11 minutes ago by a worker that stopped mid-send
        conn.execute(text("UPDATE notifications SET send_tries = 1, claimed_at = now() - interval '11 minutes', "
                          "next_send_at = now() - interval '1 minute' WHERE org_id = :o AND kind = :k"),
                     {"o": org["org_id"], "k": KIND})
    assert _sweep() == 0 and _markers(org) == [(org["admin_email"], user_notifications.EMAIL_FAILED)]
    _age_window(org, timedelta(hours=24, minutes=1))

    assert _refuse(token).status_code == 401
    assert len(_markers(org)) == 1, "a second email inside 24 hours of one that may have gone"
    with engine.begin() as conn:
        conn.execute(text("UPDATE notifications SET claimed_at = now() - interval '25 hours' "
                          "WHERE org_id = :o AND kind = :k"), {"o": org["org_id"], "k": KIND})
    assert _refuse(token).status_code == 401
    assert len(_markers(org)) == 2 and _drain() == 1 and len(_tripwires(sent)) == 1, sent


class _Stopped(BaseException):
    """The worker stopping between its claim and its settle: no `except Exception` catches it."""


def test_a_claim_that_stopped_mid_send_is_closed_within_minutes_never_during_a_send(make_org, client, monkeypatch):
    """#485 (iii) · a claim holds its marker as long as one send can take (`HANDOFF_CLAIM_HOLD`, two minutes; a send
    times out at ten seconds), not ten minutes: the sweep after that closes a claim whose worker stopped, and the
    console says so then. A sweep inside the hold leaves it alone."""
    _mail(monkeypatch)
    org = make_org()
    _code_required(org)
    assert _refuse(_mint(client, org)).status_code == 401
    t0 = datetime.now(timezone.utc)
    real = user_notifications.send_handoff_refused_alert

    def stopped(db, marker):
        raise _Stopped()
    monkeypatch.setattr(user_notifications, "send_handoff_refused_alert", stopped)
    with pytest.raises(_Stopped):
        _sweep(now=t0)
    monkeypatch.setattr(user_notifications, "send_handoff_refused_alert", real)

    assert _sweep(now=t0 + timedelta(seconds=30)) == 0
    assert _markers(org) == [(org["admin_email"], user_notifications.EMAIL_PENDING)], "closed during a send"
    assert _sweep(now=t0 + timedelta(minutes=3)) == 0
    assert _markers(org) == [(org["admin_email"], user_notifications.EMAIL_FAILED)], "still held three minutes on"


def test_one_sweep_closes_every_stale_claim_however_many(make_org, client, monkeypatch):
    """#485 (iv) · the probe read `limit + 20` rows, fresh markers first, so stale claims beyond that waited for later
    ticks while the docstring said any number were closed. They are closed in one statement now, before the probe."""
    sent = _mail(monkeypatch)
    stale, org = make_org(), make_org()
    _insert_markers(stale, 25, state="email_pending", tries=1, claimed="11 minutes", due="1 minute")
    _code_required(org)
    assert _refuse(_mint(client, org)).status_code == 401

    assert _sweep() == 1 and [m["to"] for m in sent] == [org["admin_email"]]
    left = [state for _email, state in _markers(stale)]
    assert left == [user_notifications.EMAIL_FAILED] * 25, f"{left.count('email_pending')} stale claims still open"


def test_the_resend_restages_only_a_tried_marker_of_a_workspace_with_no_email_in_24_hours(
        make_org, make_staff, staff_login, monkeypatch):
    """#485 (v) · the resend re-staged every failed tripwire marker of the day: a marker the next window superseded
    (never claimed), which its own window's email replaced, and a workspace that had an email in the last 24 hours.
    It re-stages a marker that was tried and failed, in a workspace the 24-hour cap leaves open."""
    _mail(monkeypatch)
    a, b = make_org(), make_org()
    _insert_markers(a, 1, state="email_failed", tries=1, claimed=None, due=None)          # superseded
    _insert_markers(a, 1, state="email_failed", tries=5, claimed=None, due=None)          # its tries used up
    _insert_markers(b, 1, state="email_failed", tries=5, claimed=None, due=None)
    _insert_markers(b, 1, state="email_sent", tries=1, claimed="2 hours", due=None)       # b had an email today
    staff = make_staff(role="operator")
    console = staff_login(staff["email"], staff["password"])
    day = datetime.now(timezone.utc).date().isoformat()

    assert console.post(f"/admin/v1/health/email-failures/resend?day={day}").json()["restaged"] == 1
    assert sorted(s for _e, s in _markers(a)) == ["email_failed", "email_pending"], _markers(a)
    assert sorted(s for _e, s in _markers(b)) == ["email_failed", "email_sent"], _markers(b)


def test_a_marker_whose_every_try_failed_does_not_shut_the_next_window(make_org, client, monkeypatch):
    """#485 (code review) · a marker that failed all its tries kept its last claim time, so the cap read it as an
    email that may have gone and the next day's refusal staged nothing: an outage cost a whole day of tripwires. Its
    fate is known (nothing went), so it keeps no claim time and the next window stages. Only a claim the sweep closed
    as stale counts."""
    calls: list = []
    monkeypatch.setattr(mfa.email, "send_email", lambda **kw: (calls.append(kw), False)[1])
    org = make_org()
    _code_required(org)
    token = _mint(client, org)
    assert _refuse(token).status_code == 401
    t = datetime.now(timezone.utc)
    _sweep(now=t)
    for gap in user_notifications.HANDOFF_ALERT_GAPS:
        t = t + gap + timedelta(seconds=1)
        _sweep(now=t)
    assert len(calls) == user_notifications.HANDOFF_ALERT_TRIES
    assert _markers(org) == [(org["admin_email"], user_notifications.EMAIL_FAILED)]
    _age_window(org, timedelta(hours=24, minutes=1))

    assert _refuse(token).status_code == 401
    assert _markers(org) == [(org["admin_email"], user_notifications.EMAIL_FAILED),
                             (org["admin_email"], user_notifications.EMAIL_PENDING)], "the outage shut the next day"


def test_the_resend_waits_out_a_stale_claim_as_the_cap_does(make_org, make_staff, staff_login, monkeypatch):
    """#485 (code review) · a claim the sweep closed as stale may have sent its email, so the 24-hour cap counts it;
    the resend now reads the cap the same way, and re-staging that marker inside the day would be the duplicate the
    cap exists to stop. A workspace whose marker used up its tries has no such claim, and is re-staged."""
    _mail(monkeypatch)
    stale, spent = make_org(), make_org()
    _insert_markers(stale, 1, state="email_failed", tries=1, claimed="1 hour", due=None)
    _insert_markers(spent, 1, state="email_failed", tries=5, claimed=None, due=None)
    staff = make_staff(role="operator")
    console = staff_login(staff["email"], staff["password"])
    day = datetime.now(timezone.utc).date().isoformat()

    assert console.post(f"/admin/v1/health/email-failures/resend?day={day}").json()["restaged"] == 1
    assert _markers(stale) == [(stale["admin_email"], user_notifications.EMAIL_FAILED)], _markers(stale)
    assert _markers(spent) == [(spent["admin_email"], user_notifications.EMAIL_PENDING)], _markers(spent)


# -- L17 rework 1 · the resend reads each marker's own admin; a marker that failed before the deploy


def test_the_resend_restages_an_admins_failed_marker_when_another_admins_email_went(
        make_org, make_staff, staff_login, monkeypatch):
    """L17 rework 1 · the resend held back every failed marker of a workspace where any tripwire email went in the
    last 24 hours, so one admin's email that went kept another admin's, which failed, from being resent that day.
    Each marker is read by its own admin: another admin's email holds nothing back, while the same admin's still
    does (the duplicate the 24-hour cap stops)."""
    _mail(monkeypatch)
    org = make_org()
    second = f"second-{secrets.token_hex(4)}@test.dev"
    _add_user(org, second, "admin")
    _insert_markers(org, 1, state="email_sent", tries=1, claimed="2 hours", due=None)             # the first's went
    _insert_markers(org, 1, state="email_failed", tries=5, claimed=None, due=None, email=second)  # the second's failed
    staff = make_staff(role="operator")
    console = staff_login(staff["email"], staff["password"])
    day = datetime.now(timezone.utc).date().isoformat()

    assert console.post(f"/admin/v1/health/email-failures/resend?day={day}").json()["restaged"] == 1
    assert sorted(_markers(org)) == sorted([(org["admin_email"], user_notifications.EMAIL_SENT),
                                            (second, user_notifications.EMAIL_PENDING)]), _markers(org)


def test_a_marker_that_failed_every_try_before_the_deploy_neither_shuts_the_window_nor_waits_out_the_resend(
        make_org, client, make_staff, staff_login, monkeypatch):
    """L17 rework 1 · the code before this branch left a marker whose every try failed with its last claim time, and
    the cap counts a failed marker with a claim time as an email that may have gone: a workspace whose tripwire
    failed in the hours before the deploy would have had no tripwire for 24 hours after it, and the resend would have
    skipped it. A failed marker whose tries ran out is read by its tries: nothing went. (The resend leaves `shut`'s
    old marker alone: its admin's new one is pending, and goes.)"""
    _mail(monkeypatch)
    shut, resent = make_org(), make_org()
    for org in (shut, resent):                       # as the old code left it: every try failed, the claim kept
        _insert_markers(org, 1, state="email_failed", tries=user_notifications.HANDOFF_ALERT_TRIES,
                        claimed="3 hours", due=None)
    _code_required(shut)

    assert _refuse(_mint(client, shut)).status_code == 401
    assert _markers(shut) == [(shut["admin_email"], user_notifications.EMAIL_FAILED),
                              (shut["admin_email"], user_notifications.EMAIL_PENDING)], "the old marker shut the window"
    staff = make_staff(role="operator")
    console = staff_login(staff["email"], staff["password"])
    day = datetime.now(timezone.utc).date().isoformat()
    assert console.post(f"/admin/v1/health/email-failures/resend?day={day}").json()["restaged"] == 1
    assert _markers(resent) == [(resent["admin_email"], user_notifications.EMAIL_PENDING)], _markers(resent)
    assert _markers(shut) == [(shut["admin_email"], user_notifications.EMAIL_FAILED),
                              (shut["admin_email"], user_notifications.EMAIL_PENDING)], _markers(shut)


def test_a_claim_closed_as_stale_on_its_last_try_still_counts_for_the_day(
        make_org, client, make_staff, staff_login, monkeypatch):
    """L17 rework 1, code review · a resent marker gets its one try at the last count (tries 4, then 5), so a worker
    that stops between that send and its settle leaves a claim the sweep closes on the last try. Read by its tries
    alone, that marker, whose email may have gone, no longer counted: the next refusal staged and a second press of
    the resend re-staged it, inside the 24 hours. The stale close keeps its hold's end (`next_send_at`), which a
    marker whose every try failed never has, and the cap counts it by that."""
    _mail(monkeypatch)
    org = make_org()
    _code_required(org)
    _insert_markers(org, 1, state="email_pending", tries=user_notifications.HANDOFF_ALERT_TRIES,
                    claimed="11 minutes", due="9 minutes")       # claimed on its last try, never settled
    assert _sweep() == 0 and _markers(org) == [(org["admin_email"], user_notifications.EMAIL_FAILED)]

    assert _refuse(_mint(client, org)).status_code == 401
    assert len(_markers(org)) == 1, "the next refusal staged inside 24 hours of an email that may have gone"
    staff = make_staff(role="operator")
    console = staff_login(staff["email"], staff["password"])
    day = datetime.now(timezone.utc).date().isoformat()
    assert console.post(f"/admin/v1/health/email-failures/resend?day={day}").json()["restaged"] == 0
    assert _markers(org) == [(org["admin_email"], user_notifications.EMAIL_FAILED)]


def test_a_late_settle_leaves_a_claim_the_other_worker_closed_as_stale(make_org, client, monkeypatch):
    """#605 · a send that outlives HANDOFF_CLAIM_HOLD (a stalled worker: the provider's own timeout is 10 s) is
    closed as failed by the other worker's sweep, which keeps its claim time and its hold's end so the 24-hour cap
    counts it as an email that may have gone. The settle then overwrote it by id, as sent or as a try to repeat. It
    now settles only the claim it made."""
    during: list = []

    def send(**kw):
        if not during:
            during.append(_sweep(now=datetime.now(timezone.utc) + user_notifications.HANDOFF_CLAIM_HOLD
                                 + timedelta(seconds=30)))
        return True

    monkeypatch.setattr(mfa.email, "send_email", send)
    org = make_org()
    _code_required(org)
    assert _refuse(_mint(client, org)).status_code == 401

    assert _sweep() == 1
    assert during == [0]
    assert _markers(org) == [(org["admin_email"], user_notifications.EMAIL_FAILED)]
    with engine.begin() as conn:
        claimed, due = conn.execute(text("SELECT claimed_at, next_send_at FROM notifications "
                                         "WHERE org_id = :o AND kind = :k"), {"o": org["org_id"], "k": KIND}).one()
    assert claimed is not None and due is not None, "the stale close's claim time and hold's end were overwritten"
