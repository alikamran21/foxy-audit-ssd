"""The admin IP allow-list fails OPEN on an empty list — deliberately.

An operator's admin WiFi has a dynamic IP that changes daily, so a fail-closed
empty list would lock every admin out; staff login + MFA is the real gate. These
tests pin that behaviour (empty -> allow, with a one-time prod startup warning)
and confirm a POPULATED list still denies other IPs. There is intentionally no
"fail-closed" mode — see docs/Foxy_Audit_Status_Latest.md.
"""
from __future__ import annotations

import logging

from starlette.applications import Starlette
from starlette.responses import PlainTextResponse
from starlette.routing import Route
from starlette.testclient import TestClient

from edge_helpers import edge_client  # L46 · #485 · the header reaches the app through uvicorn's rule, as nginx's does

import app.middleware.admin_guard as admin_guard


class _FakeSettings:
    """Minimal stand-in for Settings — only what the middleware reads."""

    def __init__(self, allow, is_prod=False):
        self._allow = list(allow)
        self.is_prod = is_prod

    def get_admin_ip_allowlist(self):
        return list(self._allow)


def _client(monkeypatch, allow, is_prod=False) -> TestClient:
    monkeypatch.setattr(admin_guard, "get_settings", lambda: _FakeSettings(allow, is_prod))

    async def ok(request):
        return PlainTextResponse("ok")

    app_ = Starlette(routes=[Route("/admin/ping", ok)])
    app_.add_middleware(admin_guard.AdminIPAllowlistMiddleware)
    return edge_client(app_)


def test_empty_allowlist_allows_all_and_warns_in_prod(monkeypatch, caplog):
    """Empty list in prod: request is allowed through, but a one-time WARNING fires."""
    with caplog.at_level(logging.WARNING, logger="foxy.admin_guard"):
        client = _client(monkeypatch, [], is_prod=True)
        resp = client.get("/admin/ping")
    assert resp.status_code == 200 and resp.text == "ok"
    assert any("empty in prod" in rec.message for rec in caplog.records)


def test_populated_allowlist_denies_other_ips(monkeypatch):
    """A populated list 403s a client whose forwarded IP isn't on it."""
    client = _client(monkeypatch, ["203.0.113.5"])
    resp = client.get("/admin/ping", headers={"x-forwarded-for": "198.51.100.9"})
    assert resp.status_code == 403


def test_populated_allowlist_admits_listed_ip(monkeypatch):
    """A populated list admits a client whose forwarded IP is on it."""
    client = _client(monkeypatch, ["203.0.113.5"])
    resp = client.get("/admin/ping", headers={"x-forwarded-for": "203.0.113.5"})
    assert resp.status_code == 200 and resp.text == "ok"


# ── L33 · #617 · the staff list matches as the customer list does, and refuses in words ──────────────────────────

def test_a_range_admits_every_address_in_it(monkeypatch):
    """An office's /24 admits its people: before L33 the list compared strings, so a range refused everyone."""
    client = _client(monkeypatch, ["203.0.113.0/24"])
    assert client.get("/admin/ping", headers={"x-forwarded-for": "203.0.113.77"}).text == "ok"
    assert client.get("/admin/ping", headers={"x-forwarded-for": "203.0.114.1"}).status_code == 403


def test_an_ipv6_address_matches_however_it_is_written(monkeypatch):
    """The same address in another spelling is the same address, in the list and in the request."""
    client = _client(monkeypatch, ["2001:0db8:0000:0000:0000:0000:0000:0001"])
    assert client.get("/admin/ping", headers={"x-forwarded-for": "2001:db8::1"}).text == "ok"
    client = _client(monkeypatch, ["2001:db8::/32"])
    assert client.get("/admin/ping", headers={"x-forwarded-for": "2001:DB8:0:0:1::5"}).text == "ok"


def test_a_refusal_says_it_is_the_address_in_words(monkeypatch):
    """An API call gets the console's `{"detail": ...}` shape with a code; a page load gets the sentence. Neither is
    the bare "Forbidden" it was, and the address is named in its canonical spelling."""
    client = _client(monkeypatch, ["203.0.113.5"])
    api = client.get("/admin/ping", headers={"x-forwarded-for": "198.51.100.9"})
    sentence = ("This network address (198.51.100.9) is not allowed to reach the Foxy Audit staff console. Connect "
                "from an allowed office or VPN network, or ask whoever runs Foxy's servers to add it to the staff "
                "allow-list.")
    assert (api.status_code, api.json()) == (403, {"detail": sentence, "code": "address_not_allowed"})
    page = client.get("/admin/ping", headers={"x-forwarded-for": "198.51.100.9",
                                              "accept": "text/html,application/xhtml+xml,*/*;q=0.8"})
    assert (page.status_code, page.text) == (403, sentence)
    assert page.headers["content-type"].startswith("text/plain")


def test_an_address_that_does_not_parse_is_refused_and_not_echoed(monkeypatch):
    """A forwarded value that is no address is refused, and the sentence does not repeat it."""
    client = _client(monkeypatch, ["203.0.113.5"])
    resp = client.get("/admin/ping", headers={"x-forwarded-for": "<b>not-an-ip</b>"})
    assert resp.status_code == 403
    assert "not-an-ip" not in resp.text and resp.json()["detail"].startswith("This network address is not allowed")
