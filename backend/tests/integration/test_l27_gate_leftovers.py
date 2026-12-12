"""L27 · #614 · the page gate's two leftovers, and one place that writes the sign-in's address into a reset email.

* A request carrying a marker the sign-in acts on (`reset_token`, `handoff`, `sso`) goes to the sign-in signed in or
  not, yet the gate asked who was signed in first: a wasted session read and, on the staff side, `require_staff`'s
  throttled `last_seen_at` commit. The gate asks only when it would send the page.
* The routed query was read as latin-1, so raw UTF-8 in it (a browser sends `é` raw when a link is typed or pasted)
  became mojibake in `next`. It is read as UTF-8 now.
* `page_gate.login_url(...)` was written out at each of the seven `issue_reset` call sites; one helper,
  `password_reset.sign_in_url(surface)`, says which sign-in a link goes to (the signature of `issue_reset` is kept:
  tests spy on it).
"""
from __future__ import annotations

import asyncio
import urllib.parse

import pytest

from app import main, page_gate
from app.config import get_settings


@pytest.mark.parametrize("address,live", [("/dashboard?reset_token=RT-1", "_customer_session_live"),
                                          ("/redeem?offer=X&sso=code", "_customer_session_live"),
                                          ("/admin/?reset_token=RT-2", "_staff_session_live")])
def test_a_lifted_marker_goes_to_the_sign_in_without_asking_who_is_signed_in(client, monkeypatch, address, live):
    asked = []
    monkeypatch.setattr(main, live, lambda request, db: asked.append(address) or True)
    r = client.get(address, follow_redirects=False)
    assert r.status_code == 302, r.text
    assert asked == [], "the gate read the session for a request it sends to the sign-in anyway"


@pytest.mark.parametrize("address,live", [("/dashboard", "_customer_session_live"),
                                          ("/admin/", "_staff_session_live")])
def test_a_request_without_a_marker_still_asks(client, monkeypatch, address, live):
    asked = []
    monkeypatch.setattr(main, live, lambda request, db: asked.append(address) or False)
    assert client.get(address, follow_redirects=False).status_code == 302
    assert asked == [address]


def _raw_get(path: str, query: bytes) -> dict:
    """A GET with the query's bytes as a browser can send them, raw (a test client percent-encodes them first)."""
    sent: dict = {}

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message):
        if message["type"] == "http.response.start":
            sent["status"] = message["status"]
            sent["headers"] = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in message["headers"]}

    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "GET", "scheme": "http",
             "path": path, "raw_path": path.encode(), "query_string": query, "root_path": "", "headers": [
                 (b"host", b"testserver")], "client": ("127.0.0.1", 1), "server": ("testserver", 80)}
    asyncio.run(main.customer_api(scope, receive, send))
    return sent


def test_raw_utf8_in_the_query_keeps_its_letters_in_next():
    r = _raw_get("/redeem", "offer=café&reset_token=RT".encode("utf-8"))
    assert r["status"] == 302, r
    q = urllib.parse.parse_qs(urllib.parse.urlsplit(r["headers"]["location"]).query)
    nxt = urllib.parse.urlsplit(q["next"][0])
    assert nxt.path == "/redeem" and urllib.parse.parse_qs(nxt.query) == {"offer": ["café"]}, q
    assert q["reset_token"] == ["RT"], q


def test_the_sign_in_url_is_said_in_one_place():
    from app import password_reset
    s = get_settings()
    assert password_reset.sign_in_url() == page_gate.login_url(s.dashboard_url, page_gate.CUSTOMER_LOGIN)
    assert password_reset.sign_in_url("customer") == password_reset.sign_in_url()
    assert password_reset.sign_in_url("staff") == page_gate.login_url(s.admin_url, page_gate.STAFF_LOGIN)


def test_an_app_page_is_put_on_its_sites_origin():
    """L27 rework 1 · `page_gate.origin`, the explicit helper the SSO callback puts `next` on (not `login_url(url, "")`)."""
    assert page_gate.origin("https://app.foxyaudit.tech/dashboard") == "https://app.foxyaudit.tech"
    assert page_gate.origin("/dashboard") == ""
