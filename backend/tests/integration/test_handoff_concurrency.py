"""#421 rework 2 · R3 · the five-guess cap, and single use, hold under concurrency.

At 455d3a3 `redeem_handoff` read its token row with no lock. Concurrent wrong guesses on one token each read the
same `failed_codes`, and their increments were lost, so a burst from many IPs got past the cap of five. By the same
race, two concurrent right codes, or two code-less redeems, could both spend one token. The redeem now locks the
row for its whole run (SELECT ... FOR UPDATE), and every write commits before the lock goes.

REAL concurrency against the lane database: one TestClient per thread, released together by a barrier, each request
on its own connection. To make the race certain rather than likely, each redeem sleeps INSIDE its critical section,
after it has read the row and before it writes. The check it makes there is wrapped with the sleep:
`mfa.code_matches` when a code is sent, `_handoff_needs_code` when none is. Without the lock every thread reads
before any writes; with it they take turns, and the sleep only makes the test slower.
"""

from __future__ import annotations

import hashlib
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app import mfa
from app.db import SessionLocal
from app.main import app
from app.models import AuthHandoffToken, User, UserSession
from app.routers import auth_human

RIGHT, WRONG = "246810", "135791"
BURNED = "Too many wrong codes. Try again in a minute."
PAUSE = 0.3          # seconds each redeem holds its critical section


def _mail(monkeypatch) -> None:
    monkeypatch.setattr(mfa.email, "send_email", lambda **kw: True)
    monkeypatch.setattr(mfa, "new_otp", lambda: RIGHT)


def _set(org, **fields) -> None:
    db = SessionLocal()
    try:
        user = db.execute(select(User).where(User.email == org["admin_email"])).scalars().one()
        for name, value in fields.items():
            setattr(user, name, value)
        db.commit()
    finally:
        db.close()


def _mint(client, org) -> str:
    r = client.post("/v1/auth/handoff", headers=org["auth"])
    assert r.status_code == 200, r.text
    return r.json()["token"]


def _redeem(client, token, code=None):
    # D5 · the first step says it can take the code, as the 1.18.0 desktop and the dashboard do.
    body = {"token": token, "accepts_code": True} if code is None else {"token": token, "code": code}
    return client.post("/v1/auth/handoff/redeem", json=body)


def _token_row(token):
    db = SessionLocal()
    try:
        return db.execute(select(AuthHandoffToken).where(
            AuthHandoffToken.token_hash == hashlib.sha256(token.encode("utf-8")).hexdigest())).scalars().one()
    finally:
        db.close()


def _sessions(org) -> int:
    db = SessionLocal()
    try:
        uid = db.execute(select(User.id).where(User.email == org["admin_email"])).scalar_one()
        return len(db.execute(select(UserSession).where(UserSession.user_id == uid)).scalars().all())
    finally:
        db.close()


def _held(monkeypatch, module, name) -> None:
    """Hold each redeem inside its critical section: `name` answers, then sleeps."""
    real = getattr(module, name)

    def held(*args, **kwargs):
        answer = real(*args, **kwargs)
        time.sleep(PAUSE)
        return answer
    monkeypatch.setattr(module, name, held)


def _together(calls) -> list:
    """Each call on its own thread, all released at once; their answers, in order."""
    barrier = threading.Barrier(len(calls))
    answers: list = [None] * len(calls)

    def run(i):
        barrier.wait()
        answers[i] = calls[i]()
    threads = [threading.Thread(target=run, args=(i,)) for i in range(len(calls))]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    assert not any(t.is_alive() for t in threads), "a redeem never came back"
    return answers


@pytest.mark.parametrize("n", [4, 5, 8])
def test_concurrent_wrong_guesses_are_each_counted_and_the_fifth_burns(make_org, client, monkeypatch, n):
    """Every guess the server checks is counted, however many arrive at once. The fifth burns the token, and
    anything after it meets a spent token and is not counted."""
    _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True)
    token = _mint(client, org)
    assert _redeem(client, token).json().get("code_required") is True
    _held(monkeypatch, mfa, "code_matches")
    clients = [TestClient(app) for _ in range(n)]
    answers = _together([lambda c=c: _redeem(c, token, WRONG) for c in clients])
    row = _token_row(token)
    assert row.failed_codes == min(n, 5), f"{n} concurrent wrong guesses were counted as {row.failed_codes}"
    assert (row.used_at is not None) == (n >= 5), "the token did not burn at the fifth"
    got = sorted((r.status_code, r.json().get("detail")) for r in answers)
    assert got == sorted([(401, "Invalid or expired code")] * min(n, 4) + [(429, BURNED)] * (n >= 5)
                         + [(401, "Invalid or expired handoff")] * max(0, n - 5)), got
    assert _redeem(client, token, RIGHT).status_code == (401 if n >= 5 else 200)


def test_two_concurrent_right_codes_make_exactly_one_session(make_org, client, monkeypatch):
    _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=True)
    token = _mint(client, org)
    assert _redeem(client, token).json().get("code_required") is True
    _held(monkeypatch, mfa, "code_matches")
    a, b = TestClient(app), TestClient(app)
    answers = _together([lambda: _redeem(a, token, RIGHT), lambda: _redeem(b, token, RIGHT)])
    assert sorted(r.status_code for r in answers) == [200, 401], [r.text for r in answers]
    assert _sessions(org) == 1, "one token made two sessions"


def test_two_concurrent_code_less_redeems_make_exactly_one_session(make_org, client, monkeypatch):
    """MFA off and a proved sign-in an hour ago: the handoff is one step, and still single-use."""
    _mail(monkeypatch)
    org = make_org()
    _set(org, mfa_enabled=False, last_verified_login_at=datetime.now(timezone.utc) - timedelta(hours=1))
    token = _mint(client, org)
    _held(monkeypatch, auth_human, "_handoff_needs_code")
    a, b = TestClient(app), TestClient(app)
    answers = _together([lambda: _redeem(a, token), lambda: _redeem(b, token)])
    assert sorted(r.status_code for r in answers) == [200, 401], [r.text for r in answers]
    assert _sessions(org) == 1, "one token made two sessions"
