"""#450 item 1 · the demo's sign-in link signs the browser in locally, with no mailbox. Since L25 it opens the sign-in
page with the token in its fragment (`/login#handoff=`), which redeems it and goes on to the dashboard (L27 · #616:
this said "opens the dashboard").

Since #421 a handoff for an admin whose last proved sign-in is more than seven days old (or never happened) stops
at an emailed code, and a local stack without BREVO_API_KEY only writes that email to its log. mock_llm minted
its link from the SDK key alone, so on a fresh local stack the link went to the code step and no further. It now
signs the seeded admin in with the seeded password first, as e2e/run_e2e.py does (a proved sign-in), and only on
a local stack: anywhere else the seed is not this machine's, and the link asks for the code as it should.

agentic_demo.py needs nothing: its setup signs the seeded admin in with the password before beat 5 mints its
link, so that sign-in is already proved.

Driven, not read: requests.post is replaced and every call recorded.
"""
from __future__ import annotations

import importlib
import pathlib
import sys

import pytest

_DEMO = pathlib.Path(__file__).resolve().parent
_REPO = _DEMO.parent


@pytest.fixture
def mock_llm(monkeypatch):
    monkeypatch.setenv("FOXY_API_KEY", "foxy_sk_not_a_real_key_but_set")
    for name in ("FOXY_BACKEND_URL", "FOXY_ENDPOINT"):         # the demo reads both (#597): a dead port either way
        monkeypatch.setenv(name, "http://127.0.0.1:1")
    for name in ("mock_llm", "demo.mock_llm"):
        sys.modules.pop(name, None)
    monkeypatch.syspath_prepend(str(_DEMO))
    return importlib.import_module("mock_llm")


class _Reply:
    def __init__(self, body):
        self.ok, self.status_code, self._body = True, 200, body

    def json(self):
        return self._body


def _drive(monkeypatch, mod, endpoint):
    import requests
    calls = []

    def post(url, **kw):
        calls.append((url, kw.get("json")))
        return _Reply({"token": "t0k3n"} if url.endswith("/v1/auth/handoff") else {"email": "x", "role": "admin"})
    monkeypatch.setattr(requests, "post", post)
    monkeypatch.setitem(mod._LIVE, "endpoint", endpoint)
    return mod._dashboard_url(), calls


def test_locally_the_seeded_admin_signs_in_before_the_link_is_minted(monkeypatch, mock_llm):
    sys.path.insert(0, str(_REPO / "e2e"))
    import run_e2e as e2e
    url, calls = _drive(monkeypatch, mock_llm, "http://127.0.0.1:8000/")
    assert [c[0] for c in calls] == ["http://127.0.0.1:8000/v1/auth/login", "http://127.0.0.1:8000/v1/auth/handoff"], calls
    assert calls[0][1] == {"email": e2e.SEED_EMAIL, "password": e2e.SEED_PASSWORD}, "not the seeded admin"
    assert url == "http://127.0.0.1:8000/login#handoff=t0k3n", url   # L25 · the sign-in's own page, the token after #


def test_elsewhere_the_link_is_minted_alone_and_asks_for_the_code(monkeypatch, mock_llm):
    url, calls = _drive(monkeypatch, mock_llm, "https://app.foxyaudit.tech")
    assert [c[0] for c in calls] == ["https://app.foxyaudit.tech/v1/auth/handoff"], calls
    assert url == "https://app.foxyaudit.tech/login#handoff=t0k3n", url


def test_a_failed_sign_in_still_leaves_a_link(monkeypatch, mock_llm):
    import requests
    calls = []

    def post(url, **kw):
        calls.append(url)
        if url.endswith("/v1/auth/login"):
            raise requests.ConnectionError("refused")
        return _Reply({"token": "t0k3n"})
    monkeypatch.setattr(requests, "post", post)
    monkeypatch.setitem(mock_llm._LIVE, "endpoint", "http://localhost:8000")
    assert mock_llm._dashboard_url() == "http://localhost:8000/login#handoff=t0k3n", calls


def test_every_handoff_link_the_demos_build_opens_the_sign_in_with_the_token_after_the_hash():
    """L25 · #608 (MAIN's amendment, item 8): the demo, the agentic demo and the end-to-end run open the sign-in's own
    page, `/login#handoff=<token>`: the page redeems it, and a fragment never reaches a server or its logs (#535).
    mock_llm's `/?handoff=` was broken besides: nginx's root redirect drops the query, and locally `/` is JSON."""
    import re
    for rel in ("demo/mock_llm.py", "demo/agentic_demo.py", "e2e/run_e2e.py"):
        src = (_REPO / rel).read_text(encoding="utf-8")
        assert "/login#handoff=" in src, f"{rel} builds no sign-in link"
        assert not re.search(r"[?&]handoff=", src), f"{rel} still puts the token in a query"
