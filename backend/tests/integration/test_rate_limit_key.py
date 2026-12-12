"""S5 (cutover-security) · a header the caller picks never chooses the rate-limit bucket.

`routers/logs._rate_limit_key`, the key every customer-side limit counts by, was the raw `Authorization` header
whenever one was sent. A fresh junk value per request was then a fresh bucket, so the login's 10/minute, the MFA
step's 10/minute and the handoff redeem's 30/minute limited nothing for anyone willing to change one header. That
is live in production; the cut-over brings this fix.

Now:
* the human-auth routes, which no header authenticates, count by the client address (production's uvicorn runs
  with `--proxy-headers` behind a proxy that overwrites X-Forwarded-For, so that is the real client's);
* the login also counts sign-ins by the account it names (`auth_human.LOGIN_ATTEMPTS_PER_ACCOUNT`, 30 a minute),
  so many addresses cannot pile onto one account unseen, while one address, held to its own 10, can never lock the
  account out (rework 1 SR1). #485 · every attempt is counted BEFORE the password is checked: counted after a
  failure, as it was, the tries already past the check when the 30th failed all went on to bcrypt, so failures in
  flight passed the limit. A right password counts too (MAIN, 2026-10-23), which SR1 had left out;
* a route a key authenticates counts by the key it VERIFIED (`auth._verified`), never the header as sent.

Each address here is a TestClient of its own (`client=(host, port)`), which is what the socket peer is in a test.
"""

from __future__ import annotations

import hashlib
import secrets

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from app.main import app
from app.routers import auth_human
from app.routers.logs import _rate_limit_key

LOGIN_PER_MINUTE = 10
VERIFY_PER_MINUTE = 30


def _from(address: str) -> TestClient:
    return TestClient(app, client=(address, 50000))


def _junk() -> dict:
    return {"Authorization": f"Bearer {secrets.token_urlsafe(24)}"}


def test_the_key_function_never_returns_a_header_the_caller_sent():
    scope = {"type": "http", "method": "POST", "path": "/v1/auth/login", "query_string": b"",
             "headers": [(b"authorization", b"Bearer whatever-i-like")], "client": ("192.0.2.9", 4242)}
    assert _rate_limit_key(Request(scope)) == "192.0.2.9"


def test_rotating_junk_headers_from_one_address_hit_the_login_limit():
    """A different account each call, so the per-account limit never trips: the 11th is the address's."""
    c = _from("192.0.2.10")
    statuses = [c.post("/v1/auth/login", headers=_junk(),
                       json={"email": f"nobody{n}@test.dev", "password": "wrong-password"}).status_code
                for n in range(LOGIN_PER_MINUTE + 1)]
    assert statuses == [401] * LOGIN_PER_MINUTE + [429], statuses


def test_rotating_junk_headers_from_one_address_hit_the_mfa_limit():
    c = _from("192.0.2.11")
    statuses = [c.post("/v1/auth/mfa", headers=_junk(),
                       json={"email": f"nobody{n}@test.dev", "code": "000000"}).status_code
                for n in range(LOGIN_PER_MINUTE + 1)]
    assert statuses == [401] * LOGIN_PER_MINUTE + [429], statuses


ACCOUNT_FAILURES_PER_MINUTE = 30


def _sign_in(address: str, email: str, password: str) -> int:
    return _from(address).post("/v1/auth/login", json={"email": email, "password": password}).status_code


def test_one_address_at_its_limit_never_locks_the_account_out(make_org):
    """SR1 · one address spends its own 10 a minute on wrong passwords for an account; the person with the right
    password, anywhere else, still signs in. The account's bucket counts failures to 30, which one address cannot
    reach."""
    org = make_org()
    statuses = [_sign_in("192.0.2.20", org["admin_email"], "wrong-password") for _ in range(LOGIN_PER_MINUTE + 1)]
    assert statuses == [401] * LOGIN_PER_MINUTE + [429], statuses

    assert _sign_in("198.51.100.20", org["admin_email"], org["admin_password"]) == 200
    assert auth_human.LOGIN_ATTEMPTS_PER_ACCOUNT == f"{ACCOUNT_FAILURES_PER_MINUTE}/minute"


def _remaining(email: str) -> int:
    """What is left of the account's minute, read from the limiter without counting."""
    from app.routers.logs import _limits, limiter
    account = hashlib.sha256(email.encode("utf-8")).hexdigest()
    (lim,) = _limits("login-account-attempts", account, auth_human.LOGIN_ATTEMPTS_PER_ACCOUNT)
    return limiter.limiter.get_window_stats(lim.limit, account, "login-account-attempts").remaining


def test_the_attempt_is_counted_before_the_password_is_checked(make_org, monkeypatch):
    """#485 · the order is the guard: when bcrypt runs, this try is already in the account's minute, so tries in
    flight at once each take a place before any of them is checked, and the 31st is refused however they overlap."""
    org = make_org()
    seen: list = []
    real = auth_human.bcrypt.checkpw

    def checkpw(pw, hashed):
        seen.append(_remaining(org["admin_email"]))
        return real(pw, hashed)
    monkeypatch.setattr(auth_human.bcrypt, "checkpw", checkpw)

    assert _sign_in("192.0.2.25", org["admin_email"], "wrong-password") == 401
    assert seen == [ACCOUNT_FAILURES_PER_MINUTE - 1], f"left in the account's minute while bcrypt ran: {seen}"


def test_a_successful_sign_in_spends_the_accounts_bucket_too(make_org):
    """#485 (MAIN, 2026-10-23) · every attempt counts, the right password too: thirty in a minute from three
    addresses sign in, and the account's thirty-first waits for the minute, from a fourth address."""
    org = make_org()
    statuses = [_sign_in(f"192.0.2.{30 + n // LOGIN_PER_MINUTE}", org["admin_email"], org["admin_password"])
                for n in range(ACCOUNT_FAILURES_PER_MINUTE)]
    assert statuses == [200] * ACCOUNT_FAILURES_PER_MINUTE, statuses
    assert _sign_in("192.0.2.39", org["admin_email"], org["admin_password"]) == 429


def test_many_addresses_on_one_account_hit_the_accounts_limit(make_org):
    """Thirty failures from four addresses spend the account's minute; then it waits, the right password too, for the
    rest of that minute: guessing an account takes many addresses, and still reaches a limit."""
    org = make_org()
    statuses = [_sign_in(f"192.0.2.{40 + n // LOGIN_PER_MINUTE}", org["admin_email"], "wrong-password")
                for n in range(ACCOUNT_FAILURES_PER_MINUTE)]
    assert statuses == [401] * ACCOUNT_FAILURES_PER_MINUTE, statuses
    assert _sign_in("192.0.2.99", org["admin_email"], "wrong-password") == 429
    assert _sign_in("192.0.2.98", org["admin_email"], org["admin_password"]) == 429


def test_the_accounts_limit_reads_the_account_as_the_login_does(make_org):
    """Spelled as the login normalises it (trimmed, lower case), so a change of case is the same account."""
    org = make_org()
    spellings = [org["admin_email"].upper(), f"  {org['admin_email']}  ", org["admin_email"]]
    for n in range(ACCOUNT_FAILURES_PER_MINUTE):
        _sign_in(f"192.0.2.{60 + n // LOGIN_PER_MINUTE}", spellings[n % 3], "wrong-password")
    assert _sign_in("192.0.2.97", org["admin_email"], "wrong-password") == 429


def test_two_real_workspaces_from_one_address_keep_separate_buckets(make_org, client):
    one, two = make_org(), make_org()
    statuses = [client.get("/v1/verify", headers=one["auth"]).status_code for _ in range(VERIFY_PER_MINUTE + 1)]
    assert statuses == [200] * VERIFY_PER_MINUTE + [429], statuses
    assert client.get("/v1/verify", headers=two["auth"]).status_code == 200


@pytest.mark.parametrize("route", ["/v1/verify", "/v1/logs/export?format=json"])
def test_a_key_that_does_not_verify_is_refused_before_any_bucket_is_counted(make_org, client, route):
    """A junk key never reaches a limit: the dependency answers 401 first. So junk cannot spend a real key's
    bucket, and the real key's next call still answers."""
    org = make_org()
    assert all(client.get(route, headers=_junk()).status_code == 401 for _ in range(40))
    assert client.get(route, headers=org["auth"]).status_code == 200
