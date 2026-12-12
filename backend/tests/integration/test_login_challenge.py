"""#467 · the login code step proves the password step: a single-use challenge, issued with the code, hashed at rest,
and required together with the code. Customer (`/v1/auth/login` → `/v1/auth/mfa`) and staff (`/admin/v1/auth/login`
→ `/admin/v1/auth/mfa`) alike.

At 17d454a4 the code step took `{email, code}` and nothing else. A stranger who never saw the password, holding only
the email and a code read from the mailbox, got 200 and a live session, for a customer and for a superadmin; and five
wrong codes from anyone who knew the email burned the code the owner was about to type (#468 item 7). Now:

  * the password step returns `challenge` with `mfa_required`, once, and keeps only its SHA-256
    (`mfa_challenge_hash`);
  * the code step finds the one account whose challenge it is (`mfa.challenged`, constant time) before any code is
    weighed: no challenge, or a wrong one, is 401 and counts nothing, and the code is still good with the challenge;
  * the right challenge and code sign in once; a new password step replaces the challenge.
"""

from __future__ import annotations

import hashlib
import uuid
from datetime import datetime, timezone
from dataclasses import dataclass
from typing import Callable

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

import app.mfa as mfa
import app.routers.auth_staff as auth_staff
import app.routers.logs as logs_router
from app.db import SessionLocal
from app.main import app
from app.models import AdminAction, Organization, StaffUser, User

CODE, OTHER = "424242", "515151"
WRONG = ["000001", "000002", "000003", "000004", "000005"]


def _codes(monkeypatch, value: str) -> None:
    monkeypatch.setattr(mfa, "new_otp", lambda: value)
    monkeypatch.setattr(auth_staff, "_new_otp", lambda: value)


def _read(model, row_id):
    db = SessionLocal()
    try:
        return db.get(model, uuid.UUID(str(row_id)))
    finally:
        db.close()


def _mfa_on(model, row_id) -> None:
    db = SessionLocal()
    try:
        db.get(model, uuid.UUID(str(row_id))).mfa_enabled = True
        db.commit()
    finally:
        db.close()


@dataclass
class Side:
    """One sign-in, customer or staff: its account, and its two steps."""
    name: str
    email: str
    password: str
    login: str
    code_step: str
    me: str
    row: Callable[[], object]
    missing: str = mfa.CHALLENGE_MISSING_DETAIL      # #469 item 2: staff have their own

    def password_step(self, client: TestClient | None = None, password: str | None = None) -> str:
        r = (client or TestClient(app)).post(self.login, json={"email": self.email,
                                                               "password": password or self.password})
        assert r.status_code == 200 and r.json().get("mfa_required") is True, r.text
        return r.json()["challenge"]

    def send(self, code: str, challenge: str | None = None, client: TestClient | None = None):
        body = {"email": self.email, "code": code}
        if challenge is not None:
            body["challenge"] = challenge
        return (client or TestClient(app)).post(self.code_step, json=body)


@pytest.fixture(params=["customer", "staff"])
def side(request, make_org, make_staff, monkeypatch) -> Side:
    _codes(monkeypatch, CODE)
    if request.param == "customer":
        org = make_org()
        db = SessionLocal()
        try:
            uid = db.execute(select(User).where(User.email == org["admin_email"])).scalars().one().id
        finally:
            db.close()
        _mfa_on(User, uid)
        return Side("customer", org["admin_email"], org["admin_password"], "/v1/auth/login", "/v1/auth/mfa",
                    "/v1/auth/me", lambda: _read(User, uid))
    staff = make_staff()
    _mfa_on(StaffUser, staff["id"])
    return Side("staff", staff["email"], staff["password"], "/admin/v1/auth/login", "/admin/v1/auth/mfa",
                "/admin/v1/auth/me", lambda: _read(StaffUser, staff["id"]), mfa.STAFF_CHALLENGE_MISSING_DETAIL)


def test_the_password_step_returns_a_challenge_and_keeps_only_its_hash(side):
    challenge = side.password_step()
    assert isinstance(challenge, str) and len(challenge) >= 40, challenge
    stored = side.row().mfa_challenge_hash
    # #589 · through the one hasher, `mfa.hash_code`, keyed under the pepper like the code beside it.
    assert stored == mfa.hash_code(challenge) and stored != challenge
    assert stored != hashlib.sha256(challenge.encode("utf-8")).hexdigest()


def test_the_code_alone_signs_no_one_in(side):
    owner = TestClient(app)
    challenge = side.password_step(owner)
    stranger = TestClient(app)
    r = side.send(CODE, client=stranger)
    assert (r.status_code, r.json()["detail"]) == (401, side.missing), r.text
    assert stranger.get(side.me).status_code == 401
    assert side.row().mfa_failed_codes == 0, "a request with no challenge was counted"
    assert side.send(CODE, challenge, client=owner).status_code == 200, "the code did not survive the attempt"
    assert owner.get(side.me).status_code == 200


def test_a_wrong_challenge_counts_nothing(side):
    owner = TestClient(app)
    challenge = side.password_step(owner)
    for wrong in ("", "x", challenge[:-1] + ("A" if challenge[-1] != "A" else "B")):
        r = side.send(CODE, wrong)
        detail = side.missing if not wrong else mfa.CHALLENGE_WRONG_DETAIL
        assert (r.status_code, r.json()["detail"]) == (401, detail), (wrong, r.text)
    assert side.row().mfa_failed_codes == 0, "a wrong challenge was counted"
    assert side.send(CODE, challenge, client=owner).status_code == 200


def test_no_code_is_burned_without_the_password(side):
    """At 17d454a4 five wrong codes from anyone who knew the email burned the owner's code (S2: 401 x4, then 429,
    and the right code 429). Now ten, with no challenge or a wrong one, count nothing."""
    owner = TestClient(app)
    challenge = side.password_step(owner)
    answers = [side.send(code).status_code for code in WRONG] + [side.send(code, "not-it").status_code for code in WRONG]
    assert answers == [401] * 10, answers
    assert side.row().mfa_failed_codes == 0
    # The code step's own limit, ten a minute per address (every TestClient shares one), would refuse an eleventh
    # request from anyone: the limiter at work, not the burn this test is about. Reset as conftest does per test.
    logs_router.limiter.reset()
    auth_staff.limiter.reset()
    assert side.send(CODE, challenge, client=owner).status_code == 200, "the owner's code was burned by a stranger"


def test_the_right_challenge_and_code_sign_in_once(side):
    owner = TestClient(app)
    challenge = side.password_step(owner)
    assert side.send(CODE, challenge, client=owner).status_code == 200
    assert side.row().mfa_challenge_hash is None, "the challenge outlived its code"
    again = side.send(CODE, challenge)
    assert (again.status_code, again.json()["detail"]) == (401, mfa.CHALLENGE_WRONG_DETAIL), again.text


def test_a_new_password_step_replaces_the_challenge(side, monkeypatch):
    first = side.password_step()
    _codes(monkeypatch, OTHER)
    second = side.password_step()
    assert first != second
    stale = side.send(OTHER, first)
    assert (stale.status_code, stale.json()["detail"]) == (401, mfa.CHALLENGE_WRONG_DETAIL), stale.text
    assert side.row().mfa_failed_codes == 0
    assert side.send(OTHER, second).status_code == 200


def test_with_the_challenge_a_wrong_code_still_counts(side):
    """The cap iris-b7 built still holds once the challenge matches: a wrong code is counted."""
    challenge = side.password_step()
    assert side.send(WRONG[0], challenge).status_code == 401
    assert side.row().mfa_failed_codes == 1


def test_only_the_account_whose_challenge_it_is_signs_in(make_org, add_user, monkeypatch):
    """Two workspaces, one email. The password selects the account at step one; the challenge carries that
    choice to step two, and no code is tried on the other account."""
    a, b = make_org(), make_org()
    email = a["admin_email"]
    add_user(b["org_id"], email, "b-password-1", role="admin")
    db = SessionLocal()
    try:
        ids = {str(u.org_id): u.id for u in db.execute(select(User).where(User.email == email)).scalars()}
    finally:
        db.close()
    ua, ub = ids[a["org_id"]], ids[b["org_id"]]
    _mfa_on(User, ua)
    _mfa_on(User, ub)
    _codes(monkeypatch, CODE)
    ch_a = TestClient(app).post("/v1/auth/login", json={"email": email, "password": a["admin_password"]}).json()["challenge"]
    _codes(monkeypatch, OTHER)
    b_client = TestClient(app)
    ch_b = b_client.post("/v1/auth/login", json={"email": email, "password": "b-password-1"}).json()["challenge"]
    assert TestClient(app).post("/v1/auth/mfa", json={"email": email, "code": OTHER, "challenge": ch_a}).status_code == 401
    assert (_read(User, ua).mfa_failed_codes, _read(User, ub).mfa_failed_codes) == (1, 0), (
        "B's code was tried against A's account, or A's challenge reached B's")
    assert b_client.post("/v1/auth/mfa", json={"email": email, "code": OTHER, "challenge": ch_b}).status_code == 200
    assert _read(User, ub).mfa_challenge_hash is None and _read(User, ua).mfa_challenge_hash is not None, (
        "the sign-in did not land on the account whose challenge it was")


def test_a_refused_staff_code_without_the_challenge_records_nothing(make_staff, monkeypatch):
    """No challenge, no weighing, so no `staff.code_rejected` row: nothing changed, and a stranger cannot write
    the audit chain by guessing (iris-b7 rework 1 records only a counted code)."""
    _codes(monkeypatch, CODE)
    staff = make_staff()
    _mfa_on(StaffUser, staff["id"])
    challenge = TestClient(app).post("/admin/v1/auth/login", json={
        "email": staff["email"], "password": staff["password"]}).json()["challenge"]
    for code in WRONG:
        assert TestClient(app).post("/admin/v1/auth/mfa", json={"email": staff["email"], "code": code}).status_code == 401
    db = SessionLocal()
    try:
        rows = db.execute(select(AdminAction.action).where(
            AdminAction.staff_user_id == uuid.UUID(staff["id"]),
            AdminAction.action.in_(("staff.code_rejected", "staff.code_burned")))).scalars().all()
    finally:
        db.close()
    assert rows == [], rows
    assert TestClient(app).post("/admin/v1/auth/mfa", json={"email": staff["email"], "code": CODE,
                                                            "challenge": challenge}).status_code == 200


def test_an_older_app_is_told_what_to_do():
    """S3 · an installed desktop app older than this release sends no challenge; it shows this detail as it is."""
    assert "update the Foxy Audit desktop app" in mfa.CHALLENGE_MISSING_DETAIL
    assert "sign in again" in mfa.CHALLENGE_MISSING_DETAIL.lower()
    assert "sign in again" in mfa.CHALLENGE_WRONG_DETAIL.lower()


def test_a_challenge_replaced_while_the_code_step_waits_counts_nothing(side, monkeypatch):
    """`mfa.challenged` compares the challenge, then locks the account and compares again. A newer password step
    can land between the two: here it commits from another session right after the first compare. The code step
    reads the new challenge under the lock, refuses its own like any wrong one, and weighs nothing."""
    challenge = side.password_step()
    row_id = side.row().id
    model = type(side.row())
    real_matches, landed = mfa.challenge_matches, []

    def a_newer_sign_in_lands_after_the_first_compare(stored_hash, offered, **kw):   # L33 · `challenge_hash=` too
        answer = real_matches(stored_hash, offered, **kw)

        if not landed:
            landed.append(True)
            other = SessionLocal()
            try:
                fresh = other.get(model, row_id)
                fresh.mfa_code_hash = mfa.hash_code(OTHER)
                fresh.mfa_challenge_hash = mfa.hash_code("the-newer-challenge")
                other.commit()
            finally:
                other.close()
        return answer

    monkeypatch.setattr(mfa, "challenge_matches", a_newer_sign_in_lands_after_the_first_compare)
    r = side.send(CODE, challenge)
    monkeypatch.setattr(mfa, "challenge_matches", real_matches)
    assert landed, "the first compare never ran"
    assert (r.status_code, r.json()["detail"]) == (401, mfa.CHALLENGE_WRONG_DETAIL), r.text
    row = side.row()
    assert row.mfa_failed_codes == 0, "the replaced challenge's code was counted against the newer one"
    assert row.mfa_code_hash == mfa.hash_code(OTHER), "the newer sign-in's code did not survive"
    if side.name == "staff":
        db = SessionLocal()
        try:
            rows = db.execute(select(AdminAction.action).where(AdminAction.action.in_(
                ("staff.code_rejected", "staff.code_burned")))).scalars().all()
        finally:
            db.close()
        assert rows == [], rows
    assert side.send(OTHER, "the-newer-challenge").status_code == 200, "the newer sign-in could not finish"


def test_staff_are_told_to_reload_the_console():
    """#469 item 2 · the staff console has no desktop app; its missing-challenge answer says what staff can do."""
    assert mfa.STAFF_CHALLENGE_MISSING_DETAIL == ("This sign-in needs the latest version of the staff console. "
                                                  "Reload the page, then sign in again.")
    assert "desktop" not in mfa.STAFF_CHALLENGE_MISSING_DETAIL


def test_every_challenge_refusal_says_sign_in_again_and_nothing_else_does():
    """#469 item 1 · the clients read a code-step 401 ending with these words as the sign-in being over. Only the
    challenge refusals may end so: a wrong code (still worth retrying) and the burned code (a 429) do not."""
    for detail in (mfa.CHALLENGE_MISSING_DETAIL, mfa.STAFF_CHALLENGE_MISSING_DETAIL, mfa.CHALLENGE_WRONG_DETAIL):
        assert detail.lower().endswith(mfa.SIGN_IN_AGAIN), detail
    for detail in ("Invalid or expired code", mfa.BURNED_DETAIL):
        assert not detail.lower().endswith(mfa.SIGN_IN_AGAIN), detail


def test_a_workspace_deleted_between_the_two_steps_is_refused(make_org, monkeypatch):
    """#469 item 5 · as the password step refuses it, and where the code step refuses a suspended one."""
    _codes(monkeypatch, CODE)
    org = make_org()
    db = SessionLocal()
    try:
        uid = db.execute(select(User).where(User.email == org["admin_email"])).scalars().one().id
    finally:
        db.close()
    _mfa_on(User, uid)
    owner = TestClient(app)
    challenge = owner.post("/v1/auth/login", json={"email": org["admin_email"],
                                                   "password": org["admin_password"]}).json()["challenge"]
    db = SessionLocal()
    try:
        db.get(Organization, uuid.UUID(org["org_id"])).deleted_at = datetime.now(timezone.utc)
        db.commit()
    finally:
        db.close()
    r = owner.post("/v1/auth/mfa", json={"email": org["admin_email"], "code": CODE, "challenge": challenge})
    assert (r.status_code, r.json()["detail"]) == (403, "This workspace has been deleted"), r.text
    assert owner.get("/v1/auth/me").status_code == 401, "a session was established for a deleted workspace"
