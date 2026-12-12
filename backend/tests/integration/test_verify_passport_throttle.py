"""#427 (IriusRisk IR-8, the code half) · the two CPU paths are throttled.

`GET /v1/verify` recomputes the caller's whole hash chain (up to 50,000 rows),
`GET /v1/verify/hash/{chain_hash}` recomputes one row, and `POST /v1/passport`
recomputes a window of the chain and renders a PDF. Until #427 none of the
three carried a `@limiter.limit`, though 32 other routes did, so one API key
could keep a worker busy recomputing its ledger in a loop.

The limits use the app's one customer-side Limiter (`routers/logs.py`) and its
key function, which is the API key the route's auth VERIFIED when there is one
and the client address otherwise (cutover-security S5: never the header as the
caller sent it). That is why the SDK's `foxy doctor` (one Bearer call to
/v1/verify per run) is keyed apart from a dashboard session, and from any other
workspace's key: another caller exhausting its own bucket costs it nothing.

The numbers are MAIN's (foxy-extras/done/iris-b3a.md, D2): 30/minute for each verify
route, 6/minute for the Passport, the same rate as the log export.
"""

from __future__ import annotations

import hashlib
import sys

from app.routers import logs as _logs

VERIFY_PER_MINUTE = 30
PASSPORT_PER_MINUTE = 6

_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731


def _stub_renderer(monkeypatch) -> None:
    """A weasyprint stand-in, so the Passport answers without rendering a PDF
    (the same stand-in tests/integration/test_passport.py installs)."""
    class _FakeHTML:
        def __init__(self, string=None, **_kw):
            pass

        def write_pdf(self):
            return b"%PDF-1.7\nstub\n%%EOF"

    fake = type(sys)("weasyprint")
    fake.HTML = _FakeHTML
    monkeypatch.setitem(sys.modules, "weasyprint", fake)


def _exhaust(call, limit: int) -> None:
    for attempt in range(1, limit + 1):
        status = call().status_code
        assert status == 200, f"call {attempt} of {limit} answered {status}"
    assert call().status_code == 429, f"call {limit + 1} was not throttled"


def test_verify_answers_429_on_the_31st_call_in_a_minute(make_org, client):
    org = make_org()
    verify = lambda: client.get("/v1/verify", headers=org["auth"])  # noqa: E731
    _exhaust(verify, VERIFY_PER_MINUTE)
    _logs.limiter.reset()
    assert verify().status_code == 200, "a call after the window reset was refused"


def test_verify_hash_answers_429_on_the_31st_call_in_a_minute(make_org, client):
    org = make_org()
    lookup = lambda: client.get(  # noqa: E731
        f"/v1/verify/hash/{_h('no-such-row')}", headers=org["auth"])
    _exhaust(lookup, VERIFY_PER_MINUTE)
    _logs.limiter.reset()
    assert lookup().status_code == 200, "a call after the window reset was refused"


def test_the_two_verify_routes_are_counted_apart(make_org, client):
    """Each route carries its own limit: a whole-chain loop does not also
    lock the one-row lookup a dashboard card uses."""
    org = make_org()
    _exhaust(lambda: client.get("/v1/verify", headers=org["auth"]), VERIFY_PER_MINUTE)
    assert client.get(f"/v1/verify/hash/{_h('x')}", headers=org["auth"]).status_code == 200


def test_passport_answers_429_on_the_7th_call_in_a_minute(make_org, client, monkeypatch):
    _stub_renderer(monkeypatch)
    org = make_org()
    passport = lambda: client.post("/v1/passport", headers=org["auth"])  # noqa: E731
    _exhaust(passport, PASSPORT_PER_MINUTE)
    _logs.limiter.reset()
    assert passport().status_code == 200, "a call after the window reset was refused"


def test_foxy_doctors_one_verify_is_unaffected_by_a_dashboard_or_another_key(
        make_org, client, login):
    """The SDK path. `foxy doctor` (sdk/src/foxy_audit/cli.py) sends ONE
    `GET /v1/verify` with `Authorization: Bearer <key>`. A dashboard session on
    the same address that has spent its own bucket, and another workspace's key
    that has spent its bucket, both leave that one call answering 200."""
    org, other = make_org(), make_org()
    session = login(org["admin_email"], org["admin_password"])
    _exhaust(lambda: session.get("/v1/verify"), VERIFY_PER_MINUTE)
    _exhaust(lambda: client.get("/v1/verify", headers=other["auth"]), VERIFY_PER_MINUTE)

    doctor = client.get("/v1/verify", headers={"Authorization": f"Bearer {org['api_key']}"})
    assert doctor.status_code == 200
    assert doctor.json()["ok"] is True          # an empty chain is intact
