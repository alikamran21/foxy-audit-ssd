"""The dashboard routes send a script-src built from the bytes they serve (#430, IR-9).

The middleware's default CSP has no `script-src`, so any HTML injection on the
dashboard ran script with the session. `/dashboard` and `/redeem` now send

    script-src 'self' <one sha256 per inline script> https://accounts.google.com/gsi/client;
    script-src-attr 'none'; frame-ancestors 'none'; object-src 'none'; base-uri 'self'

This file checks the header against the BODY it came with, using its own
extraction of the inline scripts (not app.page_csp's), so the two
implementations must agree for it to pass. It also checks that every other
route keeps the default, and that the snapshot follows the file on disk: a
rewrite is served with its own hashes, and a half-written file is not served
at all — the last good copy is, with the policy that covers it.

L25 (#608): the app pages are sent to a session only (test_l25_page_gate.py), so they are read here with one; a
client without one is sent to the sign-in, whose own pages, /login and /admin/login, are held here too.
"""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import pathlib
import re

import pytest

REPO = pathlib.Path(__file__).resolve().parents[3]
DASHBOARD = REPO / "foxy-dashboard" / "foxy-audit-premium.html"
LOGIN = REPO / "foxy-dashboard" / "login.html"
GSI = "https://accounts.google.com/gsi/client"
DEFAULT = "frame-ancestors 'none'; object-src 'none'; base-uri 'self'"
UNSAFE = ("'unsafe-inline'", "'unsafe-hashes'", "'unsafe-eval'", "'strict-dynamic'")


def _inline_script_hashes(body: bytes) -> list[str]:
    """An independent extraction: a regex over the LF-normalised text, where
    app.page_csp uses html.parser. Every script tag without a src attribute."""
    text = body.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    bodies = re.findall(r"<script(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script\s*>", text, re.S | re.I)
    return ["'sha256-" + base64.b64encode(hashlib.sha256(b.encode()).digest()).decode() + "'"
            for b in bodies]


@pytest.fixture
def customer_client(make_org, login):
    """L25 · a session, which the dashboard's routes send their page to (a client without one is sent on)."""
    org = make_org(access="pro")
    return login(org["admin_email"], org["admin_password"], with_step_up=False)


@pytest.fixture
def staff_client(make_staff, staff_login):
    """L25 · a staff session, which the console's route sends its page to."""
    s = make_staff()
    return staff_login(s["email"], s["password"], with_step_up=False)


def _directives(header: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for part in header.split(";"):
        words = part.split()
        if words:
            assert words[0] not in out, f"directive {words[0]} appears twice"
            out[words[0]] = words[1:]
    return out


@pytest.mark.parametrize("path", ["/dashboard", "/redeem?offer=SOME-CODE"])
def test_the_dashboard_routes_send_a_policy_that_covers_exactly_what_they_serve(customer_client, path):
    r = customer_client.get(path, follow_redirects=False)
    assert r.status_code == 200
    assert r.content == DASHBOARD.read_bytes(), "the route does not serve the dashboard file"
    header = r.headers.get("content-security-policy", "")
    d = _directives(header)

    assert "script-src" in d, f"no script-src — any injected markup runs script: {header!r}"
    expected = _inline_script_hashes(r.content)
    assert len(expected) >= 30, "the independent extractor found too few scripts"
    hashes = [w for w in d["script-src"] if w.startswith("'sha256-")]
    assert hashes == expected, (
        f"{len(hashes)} hashes for {len(expected)} inline scripts, or not the same ones: "
        f"a script without its hash is blocked, a hash without its script is a hole")
    # L25 (#608): Google Identity's script, the one external source it had, went with the sign-in to login.html
    assert sorted(set(d["script-src"]) - set(hashes)) == ["'self'"], d["script-src"]
    assert d.get("script-src-attr") == ["'none'"], "inline on*= handlers must not run"
    for name, value in (("frame-ancestors", "'none'"), ("object-src", "'none'"), ("base-uri", "'self'")):
        assert d.get(name) == [value], f"{name} was dropped from the page policy"
    assert "default-src" not in d, "no default-src: fonts, images, styles and frames are unchanged"
    for word in UNSAFE:
        assert word not in header, f"{word} in the dashboard policy"


def test_the_page_says_when_its_bytes_change(customer_client):
    r = customer_client.get("/dashboard", follow_redirects=False)
    assert r.status_code == 200, r.status_code
    etag, modified = r.headers.get("etag"), r.headers.get("last-modified")
    assert etag and etag.startswith('"') and etag.endswith('"'), f"ETag {etag!r}"
    assert etag.strip('"') == hashlib.sha256(r.content).hexdigest(), (
        "the ETag must change whenever the bytes do, so it is taken from the bytes")
    assert modified and modified.endswith(" GMT"), f"Last-Modified {modified!r}"
    assert r.headers["content-type"] == "text/html; charset=utf-8"


@pytest.mark.parametrize("path", ["/health/ready", "/v1/health", "/admin/v1/auth/me"])
def test_every_other_route_keeps_the_default_policy(client, path):
    """The two page policies must not leak: every API route, on the customer app AND the admin
    sub-app (which has its own copy of the middleware), keeps the default."""
    r = client.get(path)
    assert r.headers.get("content-security-policy") == DEFAULT, (
        f"{path}: the per-page policy must not leak onto other routes")
    assert GSI not in r.headers.get("content-security-policy", "")


# ── the admin console (#430 part 2, iris-b3b2) ──────────────────────────────
ADMIN = REPO / "foxy-adminpage" / "index.html"


def test_the_admin_console_sends_a_policy_that_covers_exactly_what_it_serves(staff_client):
    """The staff session is the most powerful cookie in the product. The explicit header must beat
    the admin sub-app's own `setdefault`, and — unlike the dashboard — allow NO external script."""
    r = staff_client.get("/admin/", follow_redirects=False)
    assert r.status_code == 200
    assert r.content == ADMIN.read_bytes(), "the route does not serve the admin console file"
    header = r.headers.get("content-security-policy", "")
    d = _directives(header)
    assert "script-src" in d, f"no script-src on the admin console — injected markup runs script: {header!r}"
    expected = _inline_script_hashes(r.content)
    assert len(expected) == 2, f"the admin console has two inline scripts, the extractor found {len(expected)}"
    assert d["script-src"] == ["'self'", *expected], (
        f"the admin policy must be 'self' plus one hash per inline script and NOTHING else: {d['script-src']}")
    assert d.get("script-src-attr") == ["'none'"]
    for name, value in (("frame-ancestors", "'none'"), ("object-src", "'none'"), ("base-uri", "'self'")):
        assert d.get(name) == [value], f"{name} was dropped from the admin policy"
    assert "default-src" not in d
    for word in (*UNSAFE, GSI, "https:", "http:"):
        assert word not in header, f"{word} in the admin console's policy"
    assert r.headers["etag"].strip('"') == hashlib.sha256(r.content).hexdigest()
    assert r.headers.get("last-modified", "").endswith(" GMT")
    assert r.headers["content-type"] == "text/html; charset=utf-8"


def test_the_admin_snapshot_follows_the_file_and_never_serves_a_half_written_one(
        staff_client, monkeypatch, tmp_path, caplog):
    client = staff_client
    import app.main as main

    copy = tmp_path / "index.html"
    original = ADMIN.read_bytes().replace(b"\r\n", b"\n")
    base_ns = 1_800_000_000 * 10**9
    _bump(copy, original, base_ns)
    monkeypatch.setenv("FOXY_ADMIN_HTML", str(copy))
    monkeypatch.setattr(main, "_ADMIN_PAGE", main._admin_page())

    def hashes(r):
        return [w for w in _directives(r.headers["content-security-policy"])["script-src"]
                if w.startswith("'sha256-")]

    first = client.get("/admin/")
    assert first.content == original and hashes(first) == _inline_script_hashes(original)

    rewritten = original.replace(b"<script>", b"<script>/* a new build */", 1)
    _bump(copy, rewritten, base_ns + 10**9)
    second = client.get("/admin/")
    assert second.content == rewritten, "the rewrite was not picked up"
    assert hashes(second) == _inline_script_hashes(rewritten), "new bytes went out with the old hashes"

    with caplog.at_level(logging.ERROR, logger="foxy.page_csp"):
        _bump(copy, rewritten[: len(rewritten) // 2], base_ns + 2 * 10**9)
        third, fourth = client.get("/admin/"), client.get("/admin/")
    for r in (third, fourth):
        assert r.content == rewritten, "a half-written admin console was served"
        assert r.headers["content-security-policy"] == second.headers["content-security-policy"]
    assert len([rec for rec in caplog.records if rec.name == "foxy.page_csp"]) == 1


def _bump(path: pathlib.Path, content: bytes, stamp_ns: int) -> None:
    """Write, then pin mtime explicitly: two writes inside one clock tick must
    still look like a change, as they would to a real checkout."""
    path.write_bytes(content)
    os.utime(path, ns=(stamp_ns, stamp_ns))


def test_the_snapshot_follows_the_file_and_never_serves_a_half_written_one(
        customer_client, monkeypatch, tmp_path, caplog):
    client = customer_client
    import app.main as main

    copy = tmp_path / "foxy-audit-premium.html"
    original = DASHBOARD.read_bytes().replace(b"\r\n", b"\n")
    base_ns = 1_800_000_000 * 10**9
    _bump(copy, original, base_ns)
    monkeypatch.setenv("FOXY_DASHBOARD_HTML", str(copy))
    monkeypatch.setattr(main, "_DASHBOARD_PAGE", main._dashboard_page())

    first = client.get("/dashboard")
    assert first.content == original
    assert [w for w in _directives(first.headers["content-security-policy"])["script-src"]
            if w.startswith("'sha256-")] == _inline_script_hashes(original)

    # A deploy rewrites one inline script under the running app.
    rewritten = original.replace(b"<script>", b"<script>/* a new build */", 1)
    assert rewritten != original
    _bump(copy, rewritten, base_ns + 10**9)
    second = client.get("/dashboard")
    assert second.content == rewritten, "the rewrite was not picked up"
    assert [w for w in _directives(second.headers["content-security-policy"])["script-src"]
            if w.startswith("'sha256-")] == _inline_script_hashes(rewritten), (
        "the new bytes went out with the old hashes — every changed script is blocked")
    assert second.headers["etag"] != first.headers["etag"]

    # Mid-checkout: half the file is on disk.
    with caplog.at_level(logging.ERROR, logger="foxy.page_csp"):
        _bump(copy, rewritten[: len(rewritten) // 2], base_ns + 2 * 10**9)
        third = client.get("/dashboard")
        fourth = client.get("/dashboard")
    for r in (third, fourth):
        assert r.content == rewritten, "a half-written file was served"
        assert r.headers["content-security-policy"] == second.headers["content-security-policy"]
        assert r.headers["etag"] == second.headers["etag"]
    errors = [rec for rec in caplog.records if rec.name == "foxy.page_csp"]
    assert len(errors) == 1, f"one error per bad state, not one per request: {len(errors)}"

    # The checkout finishes: the next request serves it.
    finished = rewritten.replace(b"a new build", b"the finished build")
    _bump(copy, finished, base_ns + 3 * 10**9)
    fifth = client.get("/dashboard")
    assert fifth.content == finished
    assert [w for w in _directives(fifth.headers["content-security-policy"])["script-src"]
            if w.startswith("'sha256-")] == _inline_script_hashes(finished)


# ── L25 · the two sign-in pages (#608) ─────────────────────────────────────────
ADMIN_LOGIN = REPO / "foxy-adminpage" / "login.html"


@pytest.mark.parametrize("path, page, external", [("/login", LOGIN, [GSI]), ("/admin/login", ADMIN_LOGIN, [])],
                         ids=["customer", "staff"])
def test_each_sign_in_page_sends_a_policy_that_covers_exactly_what_it_serves(client, path, page, external):
    """Each sign-in, a document of its own, is sent to anyone under the policy built from its own bytes: one hash per
    inline script, Google Identity's script on the customer's only, nothing external on the staff one."""
    r = client.get(path, follow_redirects=False)
    assert r.status_code == 200 and r.content == page.read_bytes(), f"{path} does not serve {page.name}"
    header = r.headers.get("content-security-policy", "")
    d = _directives(header)
    expected = _inline_script_hashes(r.content)
    assert expected, "the independent extractor found no script"
    assert d["script-src"] == ["'self'", *expected, *external], d["script-src"]
    assert d.get("script-src-attr") == ["'none'"]
    for name, value in (("frame-ancestors", "'none'"), ("object-src", "'none'"), ("base-uri", "'self'")):
        assert d.get(name) == [value], f"{name} was dropped from {path}'s policy"
    for word in UNSAFE:
        assert word not in header, f"{word} in {path}'s policy"
    assert r.headers["etag"].strip('"') == hashlib.sha256(r.content).hexdigest()
