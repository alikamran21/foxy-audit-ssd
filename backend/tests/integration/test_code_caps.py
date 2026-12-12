"""#458 · #448 · every emailed code: its own row, a five-guess cap, a row lock, and a rate limit.

At 26292e71 nothing capped the guesses at an emailed 6-digit code. Four purposes a signed-in session can reach (key
regeneration, the customer MFA enrolment, the staff step-up and the staff MFA enrolment) shared the login slot, and
had no rate limit: 30 wrong key-regeneration codes in a row all got 401 and the right one still returned a fresh
org key; a session's staff step-up request replaced the login code its owner had just been emailed. Now:

  * `mfa.check_code` is the one checker: it locks the row that holds the code, compares in constant time, counts a
    wrong guess at a live code, and burns the code at the fifth. Burned answers 429 `mfa.BURNED_DETAIL` until a
    new code is issued, even for the right code.
  * each purpose has a row of its own; only the login code lives on the account, reachable only with a password;
  * every route that sends or checks a code carries a rate limit: 6/min to send, 10/min to check, per IP.

The seven rows of the plan, by what the code unlocks:
  1 customer login MFA    `/v1/auth/login` → `/v1/auth/mfa`                     users.mfa_code_*
  2 customer step-up      `/v1/auth/step-up/request` → `/confirm`               verification_codes step_up
  3 customer MFA enable   `/v1/auth/mfa/enroll` → `/v1/auth/mfa/enable`         verification_codes mfa_enable
  4 key regeneration      `/v1/keys/regenerate/request` → `/confirm`            verification_codes key_regen
  5 staff login MFA       `/admin/v1/auth/login` → `/admin/v1/auth/mfa`         staff_users.mfa_code_*
  6 staff step-up         `/admin/v1/auth/step-up/request` → `/confirm`         staff_verification_codes step_up
  7 staff MFA enable      `/admin/v1/auth/mfa/enable` → `/admin/v1/auth/mfa/confirm`  staff_verification_codes mfa_enable
"""

from __future__ import annotations

import hashlib
import hmac
import threading
import time
import uuid
from dataclasses import dataclass
from typing import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

import app.mfa as mfa
import app.routers.auth_staff as auth_staff
from app.config import get_settings
from app.db import SessionLocal
from app.main import app
from app.models import AdminAction, StaffUser, StaffVerificationCode, User, VerificationCode

RIGHT, AGAIN = "424242", "515151"
WRONG = ["000001", "000002", "000003", "000004", "000005", "000006"]
PAUSE = 0.3          # seconds each check holds its critical section in the concurrency tests


def _codes(monkeypatch, value: str) -> None:
    """Every code this test issues is `value`: the customer's and the staff side's generators."""
    monkeypatch.setattr(mfa, "new_otp", lambda: value)
    monkeypatch.setattr(auth_staff, "_new_otp", lambda: value)


def _mfa_on(model, row_id) -> None:
    db = SessionLocal()
    try:
        db.get(model, uuid.UUID(str(row_id))).mfa_enabled = True
        db.commit()
    finally:
        db.close()


def _user(email: str) -> User:
    db = SessionLocal()
    try:
        return db.execute(select(User).where(User.email == email)).scalars().one()
    finally:
        db.close()


def _staff(staff_id: str) -> StaffUser:
    db = SessionLocal()
    try:
        return db.get(StaffUser, uuid.UUID(staff_id))
    finally:
        db.close()


def _challenged(held: dict, response):
    """#467 · keep the challenge a password step returned, for the code step that must send it."""
    held["challenge"] = response.json().get("challenge")
    return response


def _row(model, purpose: str, **owner):
    db = SessionLocal()
    try:
        return mfa.latest_code_row(db, model, purpose, **owner)
    finally:
        db.close()


# ── the seven rows ────────────────────────────────────────────────────────────────────────────────────────

@dataclass
class Rig:
    """One row of the plan, set up: how to send its code, how to check one, and what a wrong one answers."""
    name: str
    issue: Callable[[], object]
    check: Callable[[str], object]
    wrong: int
    count: Callable[[], int]
    who: str = ""            # the staff member's id, on the staff rows
    stored: Callable[[], str | None] = lambda: None     # #589 · the hash the row keeps for its live code


@pytest.fixture
def rig(request, make_org, login, make_staff, staff_login):
    """The row named by the parameter, ready: a fresh account, and the client it is reached with. A login code is
    checked from a client with no session, as whoever guesses one is: a client the right code signed in carries a
    session, and its next POST is CSRF's to refuse, not the code's."""
    name = request.param
    if name in ("customer-login", "customer-step-up", "customer-mfa-enable", "key-regeneration"):
        org = make_org(access="demo")
        email, password = org["admin_email"], org["admin_password"]
        if name == "customer-login":
            _mfa_on(User, _user(email).id)
            c, held = TestClient(app), {}
            return Rig(name,
                       lambda: _challenged(held, c.post("/v1/auth/login", json={"email": email, "password": password})),
                       lambda code: TestClient(app).post("/v1/auth/mfa", json={
                           "email": email, "code": code, "challenge": held.get("challenge")}),
                       401,
                       lambda: _user(email).mfa_failed_codes,
                       stored=lambda: _user(email).mfa_code_hash)
        c = login(email, password, with_step_up=False)
        uid = _user(email).id
        route = {"customer-step-up": ("/v1/auth/step-up/request", "/v1/auth/step-up/confirm", 400, "step_up"),
                 "customer-mfa-enable": ("/v1/auth/mfa/enroll", "/v1/auth/mfa/enable", 403, "mfa_enable"),
                 "key-regeneration": ("/v1/keys/regenerate/request", "/v1/keys/regenerate/confirm", 401,
                                      "key_regen")}[name]
        return Rig(name, lambda: c.post(route[0]), lambda code: c.post(route[1], json={"code": code}), route[2],
                   lambda: _row(VerificationCode, route[3], user_id=uid).failed_codes,
                   stored=lambda: _row(VerificationCode, route[3], user_id=uid).code_hash)
    staff = make_staff()
    if name == "staff-login":
        _mfa_on(StaffUser, staff["id"])
        c, held = TestClient(app), {}
        creds = {"email": staff["email"], "password": staff["password"]}
        return Rig(name, lambda: _challenged(held, c.post("/admin/v1/auth/login", json=creds)),
                   lambda code: TestClient(app).post("/admin/v1/auth/mfa", json={
                       "email": staff["email"], "code": code, "challenge": held.get("challenge")}), 401,
                   lambda: _staff(staff["id"]).mfa_failed_codes, staff["id"],
                   stored=lambda: _staff(staff["id"]).mfa_code_hash)
    c = staff_login(staff["email"], staff["password"], with_step_up=False)
    sid = uuid.UUID(staff["id"])
    route = {"staff-step-up": ("/admin/v1/auth/step-up/request", "/admin/v1/auth/step-up/confirm", 400, "step_up"),
             "staff-mfa-enable": ("/admin/v1/auth/mfa/enable", "/admin/v1/auth/mfa/confirm", 400,
                                  "mfa_enable")}[name]
    return Rig(name, lambda: c.post(route[0]), lambda code: c.post(route[1], json={"code": code}), route[2],
               lambda: _row(StaffVerificationCode, route[3], staff_user_id=sid).failed_codes, staff["id"],
               stored=lambda: _row(StaffVerificationCode, route[3], staff_user_id=sid).code_hash)


ROWS = ["customer-login", "customer-step-up", "customer-mfa-enable", "key-regeneration",
        "staff-login", "staff-step-up", "staff-mfa-enable"]


def _sent(response) -> None:
    assert response.status_code == 200, response.text
    body = response.json()
    assert body.get("mfa_required") or body.get("status") == "code_sent", body


@pytest.mark.parametrize("rig", ROWS, indirect=True)
def test_five_wrong_codes_burn_the_code_and_then_even_the_right_one_gets_429(rig, monkeypatch):
    _codes(monkeypatch, RIGHT)
    _sent(rig.issue())
    answers = [rig.check(code).status_code for code in WRONG[:5]]
    assert answers == [rig.wrong] * 4 + [429], (rig.name, answers)
    burned = rig.check(RIGHT)
    assert burned.status_code == 429, (rig.name, burned.status_code, burned.text)
    assert burned.json()["detail"] == mfa.BURNED_DETAIL
    assert rig.count() == mfa.MAX_WRONG_CODES


@pytest.mark.parametrize("rig", ROWS, indirect=True)
def test_after_a_burn_a_new_code_works(rig, monkeypatch):
    _codes(monkeypatch, RIGHT)
    _sent(rig.issue())
    for code in WRONG[:5]:
        rig.check(code)
    _codes(monkeypatch, AGAIN)
    _sent(rig.issue())
    assert rig.count() == 0, "a new code must start a new count of five"
    fresh = rig.check(AGAIN)
    assert fresh.status_code == 200, (rig.name, fresh.status_code, fresh.text)


@pytest.mark.parametrize("rig", ROWS, indirect=True)
def test_the_right_code_within_the_cap_works_once_and_clears_the_count(rig, monkeypatch):
    _codes(monkeypatch, RIGHT)
    _sent(rig.issue())
    assert [rig.check(code).status_code for code in WRONG[:2]] == [rig.wrong] * 2
    assert rig.count() == 2
    first = rig.check(RIGHT)
    assert first.status_code == 200, (rig.name, first.status_code, first.text)
    assert rig.count() == 0, "the right code must clear the count"
    again = rig.check(RIGHT)
    assert again.status_code == rig.wrong, (rig.name, "a used code worked twice", again.status_code)


@pytest.mark.parametrize("rig", ROWS, indirect=True)
def test_589_the_row_keeps_a_keyed_hash_never_the_codes_plain_sha256(rig, monkeypatch):
    """#589 · a database reader recovered a live code from a plain SHA-256 at once (a million values). Every row keeps
    HMAC-SHA-256 under API_KEY_PEPPER with `mfa`'s label instead, and the right code still works through the route."""
    _codes(monkeypatch, RIGHT)
    _sent(rig.issue())
    stored = rig.stored()
    assert stored is not None, (rig.name, "no live code was stored")
    assert stored != hashlib.sha256(RIGHT.encode("utf-8")).hexdigest(), (rig.name, "the code is a plain SHA-256")
    keyed = hmac.new(get_settings().api_key_pepper.encode("utf-8"), b"\xfffoxy-audit emailed code v1:" + RIGHT.encode(),
                     hashlib.sha256).hexdigest()
    assert stored == keyed, (rig.name, "the code is not HMAC-SHA-256 under the pepper and the label")
    ok = rig.check(RIGHT)
    assert ok.status_code == 200, (rig.name, ok.status_code, ok.text)


# ── concurrency: the row is locked, so every guess is counted ────────────────────────────────────────────

def _held(monkeypatch) -> None:
    """Hold each check inside its critical section: `mfa.code_matches` answers, then sleeps (iris-b2d's seam)."""
    real = mfa.code_matches

    def held(*args, **kwargs):
        answer = real(*args, **kwargs)
        time.sleep(PAUSE)
        return answer
    monkeypatch.setattr(mfa, "code_matches", held)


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
    assert not any(t.is_alive() for t in threads), "a check never came back"
    return answers


def _sessions(login, org, n: int) -> list[TestClient]:
    """`n` sign-ins of one person. Not one session shared: `session_user` writes its session's row on every
    request and holds that row until the request ends, which would line the threads up by itself and hide a
    missing lock on the code's row."""
    return [login(org["admin_email"], org["admin_password"], with_step_up=False) for _ in range(n)]


def test_five_parallel_wrong_login_codes_count_five(make_org, monkeypatch):
    org = make_org()
    _mfa_on(User, _user(org["admin_email"]).id)
    _codes(monkeypatch, RIGHT)
    challenge = TestClient(app).post("/v1/auth/login", json={
        "email": org["admin_email"], "password": org["admin_password"]}).json()["challenge"]
    _held(monkeypatch)
    answers = _together([
        (lambda code=code: TestClient(app).post(
            "/v1/auth/mfa", json={"email": org["admin_email"], "code": code, "challenge": challenge}).status_code)
        for code in WRONG[:5]])
    assert sorted(answers) == [401] * 4 + [429], answers
    assert _user(org["admin_email"]).mfa_failed_codes == 5, "a concurrent guess was not counted"
    assert TestClient(app).post("/v1/auth/mfa", json={
        "email": org["admin_email"], "code": RIGHT, "challenge": challenge}).status_code == 429


def test_five_parallel_wrong_step_up_codes_count_five(make_org, login, monkeypatch):
    org = make_org()
    sessions = _sessions(login, org, 5)
    _codes(monkeypatch, RIGHT)
    _sent(sessions[0].post("/v1/auth/step-up/request"))
    _held(monkeypatch)
    answers = _together([
        (lambda s=s, code=code: s.post("/v1/auth/step-up/confirm", json={"code": code}).status_code)
        for s, code in zip(sessions, WRONG[:5])])
    assert sorted(answers) == [400] * 4 + [429], answers
    uid = _user(org["admin_email"]).id
    assert _row(VerificationCode, "step_up", user_id=uid).failed_codes == 5, "a concurrent guess was not counted"


def test_two_parallel_right_key_regeneration_codes_rotate_the_key_once(make_org, login, monkeypatch):
    org = make_org(access="demo")
    sessions = _sessions(login, org, 2)
    _codes(monkeypatch, RIGHT)
    _sent(sessions[0].post("/v1/keys/regenerate/request"))
    _held(monkeypatch)
    answers = _together([
        (lambda s=s: s.post("/v1/keys/regenerate/confirm", json={"code": RIGHT}).status_code)
        for s in sessions])
    assert sorted(answers) == [200, 401], f"one code regenerated the key {answers.count(200)} times"


# ── purposes are kept apart ───────────────────────────────────────────────────────────────────────────────

def _customer_with_a_pending_login_code(make_org, login, monkeypatch):
    """A signed-in session, and a login code pending for the same person in another browser, with the challenge
    that browser's password step returned (#467)."""
    org = make_org(access="demo")
    session = login(org["admin_email"], org["admin_password"], with_step_up=False)
    _mfa_on(User, _user(org["admin_email"]).id)
    _codes(monkeypatch, RIGHT)
    other = TestClient(app)
    challenge = other.post("/v1/auth/login", json={"email": org["admin_email"],
                                                   "password": org["admin_password"]}).json()["challenge"]
    return org, session, other, challenge


def test_a_login_code_confirms_nothing_but_the_login(make_org, login, monkeypatch):
    org, session, other, challenge = _customer_with_a_pending_login_code(make_org, login, monkeypatch)
    assert session.post("/v1/auth/step-up/confirm", json={"code": RIGHT}).status_code == 400
    assert session.post("/v1/keys/regenerate/confirm", json={"code": RIGHT}).status_code == 401
    assert session.post("/v1/auth/mfa/enable", json={"code": RIGHT}).status_code == 403
    assert other.post("/v1/auth/mfa", json={"email": org["admin_email"], "code": RIGHT,
                                            "challenge": challenge}).status_code == 200


def test_no_other_code_signs_in(make_org, login, monkeypatch):
    org = make_org(access="demo")
    session = login(org["admin_email"], org["admin_password"], with_step_up=False)
    _mfa_on(User, _user(org["admin_email"]).id)
    _codes(monkeypatch, RIGHT)
    challenge = TestClient(app).post("/v1/auth/login", json={        # a live login code, and its challenge (#467)
        "email": org["admin_email"], "password": org["admin_password"]}).json()["challenge"]
    for n, route in enumerate(("/v1/auth/step-up/request", "/v1/keys/regenerate/request", "/v1/auth/mfa/enroll")):
        code = f"77777{n}"
        _codes(monkeypatch, code)
        _sent(session.post(route))
        assert TestClient(app).post("/v1/auth/mfa", json={
            "email": org["admin_email"], "code": code, "challenge": challenge}).status_code == 401, route


def test_wrong_session_guesses_never_touch_the_login_code(make_org, login, monkeypatch):
    """iris-b2d's first-gate defect, on every purpose a session reaches: five wrong guesses at each burn that
    purpose's own code, and the login code pending in the other browser is untouched and still works."""
    org, session, other, challenge = _customer_with_a_pending_login_code(make_org, login, monkeypatch)
    before = _user(org["admin_email"])
    _codes(monkeypatch, AGAIN)
    for request_route, confirm_route in (("/v1/keys/regenerate/request", "/v1/keys/regenerate/confirm"),
                                         ("/v1/auth/step-up/request", "/v1/auth/step-up/confirm"),
                                         ("/v1/auth/mfa/enroll", "/v1/auth/mfa/enable")):
        _sent(session.post(request_route))
        assert [session.post(confirm_route, json={"code": code}).status_code for code in WRONG[:5]][-1] == 429
    after = _user(org["admin_email"])
    assert (after.mfa_code_hash, after.mfa_code_expires_at, after.mfa_failed_codes) == (
        before.mfa_code_hash, before.mfa_code_expires_at, 0)
    assert other.post("/v1/auth/mfa", json={"email": org["admin_email"], "code": RIGHT,
                                            "challenge": challenge}).status_code == 200


def test_wrong_staff_step_up_guesses_never_touch_the_staff_login_code(make_staff, staff_login, monkeypatch):
    staff = make_staff()
    session = staff_login(staff["email"], staff["password"], with_step_up=False)
    _mfa_on(StaffUser, staff["id"])
    _codes(monkeypatch, RIGHT)
    other = TestClient(app)
    creds = {"email": staff["email"], "password": staff["password"]}
    challenge = other.post("/admin/v1/auth/login", json=creds).json()["challenge"]
    before = _staff(staff["id"])
    _codes(monkeypatch, AGAIN)
    for request_route, confirm_route in (("/admin/v1/auth/step-up/request", "/admin/v1/auth/step-up/confirm"),
                                         ("/admin/v1/auth/mfa/enable", "/admin/v1/auth/mfa/confirm")):
        _sent(session.post(request_route))
        assert [session.post(confirm_route, json={"code": code}).status_code for code in WRONG[:5]][-1] == 429
    after = _staff(staff["id"])
    assert (after.mfa_code_hash, after.mfa_code_expires_at, after.mfa_failed_codes) == (
        before.mfa_code_hash, before.mfa_code_expires_at, 0)
    assert session.post("/admin/v1/auth/step-up/confirm", json={"code": RIGHT}).status_code == 429
    assert other.post("/admin/v1/auth/mfa", json={"email": staff["email"], "code": RIGHT,
                                                  "challenge": challenge}).status_code == 200


def test_a_staff_login_code_confirms_no_step_up_and_a_step_up_code_signs_no_one_in(make_staff, staff_login,
                                                                                    monkeypatch):
    staff = make_staff()
    session = staff_login(staff["email"], staff["password"], with_step_up=False)
    _mfa_on(StaffUser, staff["id"])
    _codes(monkeypatch, RIGHT)
    other = TestClient(app)
    challenge = other.post("/admin/v1/auth/login", json={"email": staff["email"],
                                                         "password": staff["password"]}).json()["challenge"]
    assert session.post("/admin/v1/auth/step-up/confirm", json={"code": RIGHT}).status_code == 400
    assert session.post("/admin/v1/auth/mfa/confirm", json={"code": RIGHT}).status_code == 400
    _codes(monkeypatch, AGAIN)
    _sent(session.post("/admin/v1/auth/step-up/request"))
    assert other.post("/admin/v1/auth/mfa", json={"email": staff["email"], "code": AGAIN,
                                                  "challenge": challenge}).status_code == 401
    assert other.post("/admin/v1/auth/mfa", json={"email": staff["email"], "code": RIGHT,
                                                  "challenge": challenge}).status_code == 200


# ── every route that sends or checks a code is rate-limited ──────────────────────────────────────────────

def _customer_session(make_org, login):
    org = make_org(access="demo")
    return login(org["admin_email"], org["admin_password"], with_step_up=False), org


SENDS = [("customer", "/v1/auth/step-up/request"), ("customer", "/v1/auth/mfa/enroll"),
         ("customer", "/v1/keys/regenerate/request"), ("staff", "/admin/v1/auth/step-up/request"),
         ("staff", "/admin/v1/auth/mfa/enable")]
CHECKS = [("customer", "/v1/auth/step-up/confirm", 400), ("customer", "/v1/auth/mfa/enable", 403),
          ("customer", "/v1/keys/regenerate/confirm", 401), ("staff", "/admin/v1/auth/step-up/confirm", 400),
          ("staff", "/admin/v1/auth/mfa/confirm", 400)]


def _session_for(side, make_org, login, make_staff, staff_login) -> TestClient:
    if side == "customer":
        return _customer_session(make_org, login)[0]
    staff = make_staff()
    return staff_login(staff["email"], staff["password"], with_step_up=False)


def _refused_by_the_limiter(response) -> bool:
    """slowapi's own 429: its body names the limit, and carries no `detail` (the cap's 429 does)."""
    return response.status_code == 429 and "detail" not in response.json()


@pytest.mark.parametrize("side,route", SENDS, ids=[r for _, r in SENDS])
def test_a_route_that_sends_a_code_allows_six_a_minute(side, route, make_org, login, make_staff, staff_login):
    client = _session_for(side, make_org, login, make_staff, staff_login)
    answers = [client.post(route) for _ in range(7)]
    assert [r.status_code for r in answers[:6]] == [200] * 6, [r.text for r in answers[:6]]
    assert _refused_by_the_limiter(answers[6]), (answers[6].status_code, answers[6].text)


@pytest.mark.parametrize("side,route,wrong", CHECKS, ids=[r for _, r, _ in CHECKS])
def test_a_route_that_checks_a_code_allows_ten_a_minute(side, route, wrong, make_org, login, make_staff,
                                                        staff_login):
    """No code is out, so no guess is counted and the cap stays out of the way: ten wrong answers, then the
    limiter's 429."""
    client = _session_for(side, make_org, login, make_staff, staff_login)
    answers = [client.post(route, json={"code": WRONG[0]}) for _ in range(11)]
    assert [r.status_code for r in answers[:10]] == [wrong] * 10, [r.text for r in answers[:10]]
    assert _refused_by_the_limiter(answers[10]), (answers[10].status_code, answers[10].text)


@pytest.mark.parametrize("route,body", [
    ("/v1/auth/mfa", {"email": "nobody@test.dev", "code": "000001"}),
    ("/admin/v1/auth/mfa", {"email": "nobody@foxy.audit", "code": "000001"}),
    ("/v1/auth/login", {"email": "nobody@test.dev", "password": "wrong-password"}),
    ("/admin/v1/auth/login", {"email": "nobody@foxy.audit", "password": "wrong-password"}),
], ids=["customer-mfa", "staff-mfa", "customer-login", "staff-login"])
def test_the_login_steps_allow_ten_a_minute(route, body, client):
    """The two login steps kept the limits they had: each one sends or checks a login code."""
    answers = [client.post(route, json=body) for _ in range(11)]
    assert [r.status_code for r in answers[:10]] == [401] * 10, [r.text for r in answers[:10]]
    assert _refused_by_the_limiter(answers[10]), (answers[10].status_code, answers[10].text)


# ── rework 1 · a refused staff code is audited, and recorded before its count commits ──────────────────────

STAFF_ROWS = ["staff-login", "staff-step-up", "staff-mfa-enable"]
PURPOSE = {"staff-login": "login", "staff-step-up": "step_up", "staff-mfa-enable": "mfa_enable"}


def _code_actions(staff_id: str) -> list[tuple[str, dict]]:
    """The staff member's code outcomes on the audit chain, in chain order."""
    db = SessionLocal()
    try:
        rows = db.execute(select(AdminAction).where(
            AdminAction.staff_user_id == uuid.UUID(staff_id),
            AdminAction.action.in_(("staff.code_rejected", "staff.code_burned"))).order_by(AdminAction.seq)
        ).scalars().all()
        return [(r.action, r.detail) for r in rows]
    finally:
        db.close()


@pytest.mark.parametrize("rig", STAFF_ROWS, indirect=True)
def test_each_counted_staff_code_is_an_audited_event(rig, monkeypatch):
    """Four wrong codes are rejected and the fifth burns it, each an admin action on the chain; the sixth changes
    nothing, so it records nothing."""
    _codes(monkeypatch, RIGHT)
    _sent(rig.issue())
    for code in WRONG:
        rig.check(code)
    code = PURPOSE[rig.name]
    assert _code_actions(rig.who) == (
        [("staff.code_rejected", {"purpose": code, "wrong": n}) for n in range(1, 5)]
        + [("staff.code_burned", {"purpose": code, "wrong": 5})])


@pytest.mark.parametrize("rig", STAFF_ROWS, indirect=True)
def test_a_staff_code_with_nothing_live_records_nothing(rig):
    assert rig.check(WRONG[0]).status_code == rig.wrong
    assert _code_actions(rig.who) == []


def test_a_refused_staff_code_blocked_by_the_chain_changes_nothing(make_staff, monkeypatch):
    """THE STATE, NOT THE STATUS CODE, as for the staff sign-in in test_admin_action_chain.py. With the audit chain
    held, a wrong staff code answers the chain's 503 "Nothing was changed", and nothing was: no count, no row. It
    is held by the SAME staff member, whose own insert holds a KEY SHARE lock on the staff row, so the check's row
    lock must not wait on it (FOR NO KEY UPDATE): under FOR UPDATE the request waits until the holder gives up."""
    import threading

    from app import admin_audit, admin_chain
    from app.admin_audit import record_admin_action

    monkeypatch.setattr(admin_chain, "ADMIN_CHAIN_LOCK_TIMEOUT_MS", 300)   # #579: the shared helper reads it there
    staff = make_staff()
    _mfa_on(StaffUser, staff["id"])
    _codes(monkeypatch, RIGHT)
    challenge = TestClient(app).post("/admin/v1/auth/login", json={
        "email": staff["email"], "password": staff["password"]}).json()["challenge"]
    holding, release = threading.Event(), threading.Event()

    def hold():
        db = SessionLocal()
        try:
            record_admin_action(db, db.get(StaffUser, uuid.UUID(staff["id"])), "test.holding_the_chain")
            holding.set()
            release.wait(timeout=25)
            db.commit()
        finally:
            db.close()

    t = threading.Thread(target=hold)
    t.start()
    try:
        assert holding.wait(timeout=20)
        started = time.monotonic()
        r = TestClient(app).post("/admin/v1/auth/mfa", json={"email": staff["email"], "code": WRONG[0],
                                                               "challenge": challenge})
        took = time.monotonic() - started
    finally:
        release.set()
        t.join(timeout=30)
    assert r.status_code == 503 and "nothing was changed" in r.text.lower(), (r.status_code, r.text)
    assert took < 10, f"the code check waited {took:.1f}s on the chain holder's row lock"
    assert _staff(staff["id"]).mfa_failed_codes == 0, "a wrong code was counted under a 503 saying nothing changed"
    assert _code_actions(staff["id"]) == []
    again = TestClient(app).post("/admin/v1/auth/mfa", json={"email": staff["email"], "code": WRONG[0],
                                                             "challenge": challenge})
    assert again.status_code == 401, again.text
    assert _staff(staff["id"]).mfa_failed_codes == 1
    assert _code_actions(staff["id"]) == [("staff.code_rejected", {"purpose": "login", "wrong": 1})]
