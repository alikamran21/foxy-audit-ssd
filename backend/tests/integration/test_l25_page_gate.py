"""L25 · #608 · the server sends an app page only to a session, and every way in still arrives.

The owner (2026-10-24, item 1 of the owner's issues note): the sign-in was drawn on top of the dashboard and the staff
console, "it should be a separate file and link to the dashboard ... having login overlayed on top is just asking to
be hacked". The owner's calls (2026-10-26): the sign-in lives at /login and /admin/login, and the server never sends
the app page without a session: it sends the visitor to the sign-in with the address in `next` (main.py's routes,
app/page_gate.py's addresses). Held here against the real app and database:

  * the gate: no session, an expired one, a revoked one, a held workspace (suspended, deleted), a staff session on the
    customer's page and a customer's on the console's, each sent to its own sign-in (302, relative, never cached),
    `next` the address asked for; a live session is served the page, never cached either; a locked workspace (no
    plan) is still sent its page, which shows the lock;
  * the two sign-in pages themselves, served under their own policies to anyone;
  * every way in: a reset or invite link (customer and staff) opens the sign-in; one already in an inbox
    (`/dashboard?reset_token=`, `/admin/?reset_token=`) still arrives there with its token at the top level, signed in
    or not; the SSO code step lands on the sign-in; an older desktop's `?handoff=` does too; a payment return and an
    email button reach the dashboard through the gate with their query in `next`;
  * `next` is only ever an app page on the same site (page_gate.safe_next), the table the sign-in page's own reader is
    held to in foxy-dashboard/test_l25_login_page.py.

    python -m pytest tests/integration/test_l25_page_gate.py -q
"""
from __future__ import annotations

import ast
import datetime as dt
import re
import uuid
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update

from app import page_csp, page_gate
from app.config import get_settings
from app.db import SessionLocal
from app.main import app
from app.models import Organization, StaffSession, User, UserSession

APP = Path(__file__).resolve().parents[2] / "app"


def _to(r) -> tuple[str, dict]:
    """A 302's sign-in path and its query, read as the browser reads it."""
    assert r.status_code == 302, (r.status_code, r.text[:200])
    loc = r.headers["location"]
    u = urlsplit(loc)
    assert not u.scheme and not u.netloc, f"the sign-in's address is relative to the site, never the Host's: {loc}"
    return u.path, {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}


def _no_store(r) -> None:
    assert r.headers.get("cache-control") == "no-store", r.headers.get("cache-control")


@pytest.fixture
def customer(make_org, login):
    org = make_org(access="pro")
    return org, login(org["admin_email"], org["admin_password"], with_step_up=False)


def _db(change) -> None:
    db = SessionLocal()                   # the superuser, past user_sessions' RLS
    try:
        change(db)
        db.commit()
    finally:
        db.close()


# ── the gate ──────────────────────────────────────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("path, want_next", [("/dashboard", "/dashboard"), ("/redeem?offer=OFF-1", "/redeem?offer=OFF-1"),
                                             ("/dashboard?checkout=success", "/dashboard?checkout=success")])
def test_no_session_is_sent_to_the_sign_in_with_the_address_it_asked_for(client, path, want_next):
    r = client.get(path, follow_redirects=False)
    assert _to(r) == ("/login", {"next": want_next})
    _no_store(r)
    assert "authGate" not in r.text


def test_a_live_session_is_served_the_dashboard_never_cached(customer):
    _, c = customer
    for path in ("/dashboard", "/redeem?offer=OFF-1"):
        r = c.get(path, follow_redirects=False)
        assert r.status_code == 200 and r.headers["content-type"].startswith("text/html"), (path, r.status_code)
        _no_store(r)
        assert "script-src" in r.headers["content-security-policy"]


def test_an_expired_session_is_sent_to_the_sign_in(customer):
    org, c = customer
    assert c.get("/dashboard", follow_redirects=False).status_code == 200
    uid = None

    def expire(db):
        nonlocal uid
        uid = db.query(User.id).filter(User.email == org["admin_email"]).scalar()
        db.execute(update(UserSession).where(UserSession.user_id == uid)
                   .values(expires_at=dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=1)))
    _db(expire)
    assert _to(c.get("/dashboard", follow_redirects=False)) == ("/login", {"next": "/dashboard"})


def test_a_revoked_session_is_sent_to_the_sign_in(customer):
    _, c = customer
    assert c.get("/dashboard", follow_redirects=False).status_code == 200
    assert c.post("/v1/auth/logout-all").status_code == 200
    assert _to(c.get("/dashboard", follow_redirects=False))[0] == "/login", "a revoked session was sent the page"


@pytest.mark.parametrize("hold", ["suspended", "deleted"])
def test_a_held_workspace_is_sent_to_the_sign_in(customer, hold):
    org, c = customer

    def held(db):
        o = db.get(Organization, uuid.UUID(org["org_id"]))
        if hold == "suspended":
            o.suspended = True
        else:
            o.deleted_at = dt.datetime.now(dt.timezone.utc)
    _db(held)
    assert _to(c.get("/dashboard", follow_redirects=False))[0] == "/login"


def test_a_locked_workspace_is_still_sent_its_page_which_shows_the_lock(make_org, login):
    """No plan and no grant: the reads answer 402 and the page shows the payment lock, so the page is sent."""
    org = make_org()
    c = login(org["admin_email"], org["admin_password"], with_step_up=False)
    assert c.get("/v1/stats").status_code == 402, "the workspace is not locked: the case is not this one"
    assert c.get("/dashboard", follow_redirects=False).status_code == 200


def test_the_staff_console_goes_only_to_a_staff_session(client, make_staff, staff_login, customer):
    r = client.get("/admin/", follow_redirects=False)
    assert _to(r) == ("/admin/login", {"next": "/admin/"})
    _no_store(r)
    s = make_staff()
    sc = staff_login(s["email"], s["password"], with_step_up=False)
    r = sc.get("/admin/", follow_redirects=False)
    assert r.status_code == 200 and "script-src" in r.headers["content-security-policy"]
    _no_store(r)
    # a staff session on the customer's page, and a customer's on the console's
    assert _to(sc.get("/dashboard", follow_redirects=False))[0] == "/login"
    assert _to(customer[1].get("/admin/", follow_redirects=False))[0] == "/admin/login"


def test_a_staff_session_past_its_two_hours_is_sent_to_the_sign_in(make_staff, staff_login):
    s = make_staff()
    sc = staff_login(s["email"], s["password"], with_step_up=False)
    _db(lambda db: db.execute(update(StaffSession).where(StaffSession.staff_user_id == uuid.UUID(s["id"]))
                              .values(created_at=dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=3))))
    assert _to(sc.get("/admin/", follow_redirects=False))[0] == "/admin/login"


def test_the_two_sign_in_pages_are_served_to_anyone_under_their_own_policies(client):
    r = client.get("/login")
    assert r.status_code == 200 and 'id="authGate"' in r.text and "billLock" not in r.text
    assert page_csp.GSI_CLIENT in r.headers["content-security-policy"]
    r = client.get("/admin/login")
    assert r.status_code == 200 and 'id="gate"' in r.text and 'id="app"' not in r.text
    assert "accounts.google.com" not in r.headers["content-security-policy"]


# ── every way in ──────────────────────────────────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("site, path, marker, sign_in, home", [
    ("customer", "/dashboard?reset_token=RT-1&utm=mail", "reset_token", "/login", "/dashboard?utm=mail"),
    ("customer", "/dashboard?handoff=HO-1", "handoff", "/login", "/dashboard"),
    ("customer", "/dashboard?sso=code", "sso", "/login", "/dashboard"),
    ("staff", "/admin/?reset_token=RT-2", "reset_token", "/admin/login", "/admin/"),
])
def test_a_link_already_sent_still_arrives_at_the_sign_in_signed_in_or_not(client, customer, make_staff, staff_login,
                                                                          site, path, marker, sign_in, home):
    if site == "customer":
        signed_in = customer[1]
    else:
        s = make_staff()
        signed_in = staff_login(s["email"], s["password"], with_step_up=False)
    for c in (client, signed_in):
        got, q = _to(c.get(path, follow_redirects=False))
        assert got == sign_in and q[marker] == parse_qs(urlsplit(path).query)[marker][0], (got, q)
        assert q["next"] == home, q


def _mail(monkeypatch) -> dict:
    """The shared email sender, patched (test_password_reset.py's way), keeping the last message."""
    from app import email as emailmod
    sent: dict = {}
    monkeypatch.setattr(emailmod, "send_email", lambda **kw: (sent.update(kw), True)[1])
    return sent


def _link(sent: dict) -> tuple:
    body = (sent.get("html") or "") + (sent.get("text") or "")
    m = re.search(r"https?://[^\s\"'<>]*?reset_token=[A-Za-z0-9_\-]+", body)
    assert m, f"no reset link in the email: {sent}"
    u = urlsplit(m.group(0).replace("&amp;", "&"))
    return u.scheme, u.netloc, u.path


def test_a_reset_link_opens_the_customer_sign_in(client, make_org, monkeypatch):
    sent = _mail(monkeypatch)
    org = make_org(access="pro")
    assert client.post("/v1/auth/forgot-password", json={"email": org["admin_email"]}).status_code == 200
    site = urlsplit(get_settings().dashboard_url)
    assert _link(sent) == (site.scheme, site.netloc, "/login")


def test_a_staff_reset_link_opens_the_staff_sign_in(client, make_staff, monkeypatch):
    sent = _mail(monkeypatch)
    s = make_staff()
    assert client.post("/admin/v1/auth/forgot-password", json={"email": s["email"]}).status_code == 200
    site = urlsplit(get_settings().admin_url)
    assert _link(sent) == (site.scheme, site.netloc, "/admin/login")


def test_every_reset_and_invite_link_is_built_for_a_sign_in():
    """The seven callers of `issue_reset`, read from the source: each passes a sign-in's address (its fourth
    argument, or a name the same function assigns it to)."""
    calls = []
    for path in sorted(APP.rglob("*.py")):
        for fn in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(fn, ast.FunctionDef):
                continue
            names = {t.id: n.value for n in ast.walk(fn) if isinstance(n, ast.Assign)
                     for t in n.targets if isinstance(t, ast.Name)}
            for node in ast.walk(fn):
                if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "issue_reset":
                    base = next((kw.value for kw in node.keywords if kw.arg == "base_url"),
                                node.args[3] if len(node.args) > 3 else None)
                    base = names.get(base.id, base) if isinstance(base, ast.Name) else base
                    calls.append((path.name, ast.unparse(base) if base is not None else ""))
    assert len(calls) == 7, calls
    # L27 · #614 · one helper says which sign-in (password_reset.sign_in_url, test_l27_gate_leftovers.py)
    staff = {"admin_staff.py", "auth_staff.py"}
    assert all(base == ("password_reset.sign_in_url('staff')" if f in staff else "password_reset.sign_in_url()")
               for f, base in calls), calls


def test_the_sso_code_step_lands_on_the_sign_in():
    src = (APP / "routers" / "sso.py").read_text(encoding="utf-8")
    # L27 · a refusal goes there too (`sso=error`); test_l27_sso_next_and_words.py drives both
    assert src.count("_sign_in_step_url(page_gate.login_url(") == 2, "the SSO code step still lands on the dashboard"


def test_a_payment_return_and_an_email_button_reach_the_dashboard_through_the_gate(client, customer):
    """MAIN's amendment: the email buttons (`user_notifications._dashboard_url`, seven since L55's Live proof alert) keep the dashboard's address; a
    cold click goes to the sign-in with it in `next`, a signed-in one straight in. A payment return the same."""
    from app import user_notifications
    tree = ast.parse((APP / "user_notifications.py").read_text(encoding="utf-8"))
    users = sorted({f.name for f in ast.walk(tree) if isinstance(f, ast.FunctionDef)
                    and any(isinstance(n, ast.Call) and getattr(n.func, "id", "") == "_dashboard_url"
                            for n in ast.walk(f))})
    assert users == sorted(["send_breach_alert", "send_new_device_alert", "send_weekly_digests",
                            "send_key_rotation_reminders", "handoff_refused_email", "send_trial_ending_notices",
                            "live_proof_email"]), users                      # L55 · Live proof's red and green emails
    button = urlsplit(user_notifications._dashboard_url())
    assert button.path == "/dashboard", button
    assert _to(client.get(button.path, follow_redirects=False)) == ("/login", {"next": "/dashboard"})
    assert customer[1].get(button.path, follow_redirects=False).status_code == 200
    assert _to(client.get("/dashboard?billing=portal", follow_redirects=False))[1] == {"next": "/dashboard?billing=portal"}


# ── next ──────────────────────────────────────────────────────────────────────────────────────────────────────────
#: the table the customer sign-in's own reader is held to (foxy-dashboard/test_l25_login_page.py, NEXT_CASES)
NEXT_CASES = [
    (None, "/dashboard"),
    ("/dashboard", "/dashboard"),
    ("/redeem?offer=OFF-1", "/redeem?offer=OFF-1"),
    ("/dashboard?checkout=success", "/dashboard?checkout=success"),
    ("/dashboard?handoff=T1&a=1", "/dashboard?a=1"),
    ("/dashboard?reset_token=R1", "/dashboard"),
    ("/dashboard?sso=code", "/dashboard"),
    ("/dashboard#elsewhere", "/dashboard"),
    ("https://evil.example/dashboard", "/dashboard"),
    ("//evil.example/dashboard", "/dashboard"),
    ("/\\evil.example/dashboard", "/dashboard"),
    ("javascript:alert(1)", "/dashboard"),
    ("/admin/", "/dashboard"),
    ("/login", "/dashboard"),
    ("/redeem/../admin/?offer=X", "/dashboard"),
    ("/Redeem?offer=X", "/dashboard"),
    ("/redeem\r\n?offer=X", "/dashboard"),
    ("/redeem?offer=" + "x" * 2100, "/dashboard"),
]


@pytest.mark.parametrize("raw, want", NEXT_CASES)
def test_next_is_only_ever_an_app_page_on_the_same_site(raw, want):
    assert page_gate.safe_next(raw, page_gate.CUSTOMER_PAGES, page_gate.CUSTOMER_HOME) == want


def test_the_staff_next_is_only_ever_the_console():
    for raw in ("/dashboard", "https://evil.example/admin/", "//evil.example/admin/", "/admin/login", "/admin"):
        assert page_gate.safe_next(raw, page_gate.STAFF_PAGES, page_gate.STAFF_HOME) == "/admin/"
    assert page_gate.safe_next("/admin/?reset_token=R&view=dense", page_gate.STAFF_PAGES,
                               page_gate.STAFF_HOME) == "/admin/?view=dense"


def test_an_outside_address_in_the_query_never_becomes_where_a_sign_in_goes(client):
    """A `next` in the app page's own query is only part of that page's query: the sign-in still goes to the page."""
    _, q = _to(client.get("/dashboard?next=https%3A%2F%2Fevil.example%2F", follow_redirects=False))
    assert page_gate.safe_next(q["next"], page_gate.CUSTOMER_PAGES, page_gate.CUSTOMER_HOME) \
        == "/dashboard?next=https%3A%2F%2Fevil.example%2F"
