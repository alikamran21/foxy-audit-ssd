"""The page policy builder and its snapshot (backend/app/page_csp.py, #430 IR-9).

Hermetic: page_csp.py is stdlib-only, loaded by path like chain.py, so this
runs with no database and no FastAPI. The route wiring is checked in
tests/integration/test_page_csp.py; this file pins the mechanism.

What goes wrong if each of these rots:
- hashing raw bytes instead of the parser's text → the CRLF dev checkout and the
  LF production checkout get different policies, and one of them blocks every
  inline script;
- a truncated file that still yields a policy → a half-deployed page is served
  with a policy that happens to cover it, and breaks in the browser;
- hashing once at startup → a `git pull` under a running API serves new bytes
  with old hashes;
- a failed re-read that drops the snapshot → the page goes down mid-checkout
  instead of serving the last good copy.
"""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import logging
import os
import pathlib

import pytest

_PATH = pathlib.Path(__file__).resolve().parents[1] / "app" / "page_csp.py"
_spec = importlib.util.spec_from_file_location("foxy_page_csp", _PATH)
page_csp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(page_csp)

DASHBOARD = pathlib.Path(__file__).resolve().parents[2] / "foxy-dashboard" / "foxy-audit-premium.html"

DOC = ("<!doctype html><html><head><script>var a = 1;\nvar b = 2;</script></head>"
       "<body><script src=\"/x.js\"></script><script>\n  go();\n</script></body></html>\n")


def _sha(text: str) -> str:
    return "'sha256-" + base64.b64encode(hashlib.sha256(text.encode()).digest()).decode() + "'"


def test_the_policy_is_one_hash_per_inline_script_and_nothing_unsafe():
    policy = page_csp.page_policy(DOC.encode(), ("https://accounts.google.com/gsi/client",))
    assert policy == (
        "script-src 'self' " + _sha("var a = 1;\nvar b = 2;") + " " + _sha("\n  go();\n")
        + " https://accounts.google.com/gsi/client; script-src-attr 'none'; "
        + page_csp.BASE_POLICY)
    for word in ("unsafe-inline", "unsafe-hashes", "unsafe-eval", "default-src"):
        assert word not in policy


@pytest.mark.parametrize("newline", ["\r\n", "\r"])
def test_line_endings_are_normalised_the_way_the_html_parser_does(newline):
    """CRLF (the Windows dev checkout) and a lone CR must hash as LF does."""
    lf = page_csp.page_policy(DOC.encode())
    assert page_csp.page_policy(DOC.replace("\n", newline).encode()) == lf


def test_every_inline_script_on_the_real_dashboard_is_hashed():
    """Against the shipped file, by a second route: the LF text split on the
    script tags. The two must agree on every body."""
    import re
    text = DASHBOARD.read_text(encoding="utf-8").replace("\r\n", "\n")
    bodies = re.findall(r"<script(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>", text, re.S)
    policy = page_csp.page_policy(DASHBOARD.read_bytes())
    assert [w for w in policy.replace(";", " ").split()
            if w.startswith("'sha256-")] == [_sha(b) for b in bodies]
    assert len(bodies) >= 30


def test_both_inline_scripts_of_the_real_admin_console_are_hashed():
    """#430 part 2: the staff console goes through the same builder — two scripts, and nothing in
    them (a `<!--`, an unclosed tag) that would make the builder refuse the file at startup."""
    import re
    admin = DASHBOARD.parents[1] / "foxy-adminpage" / "index.html"
    text = admin.read_text(encoding="utf-8").replace("\r\n", "\n")
    bodies = re.findall(r"<script(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>", text, re.S)
    policy = page_csp.page_policy(admin.read_bytes())
    assert len(bodies) == 2
    assert [w for w in policy.replace(";", " ").split()
            if w.startswith("'sha256-")] == [_sha(b) for b in bodies]


@pytest.mark.parametrize("page", ["foxy-dashboard/login.html", "foxy-adminpage/login.html"])
def test_every_inline_script_on_both_sign_in_pages_is_hashed(page):
    """L25 · #608: each sign-in, a page of its own, goes through the same builder; nothing in it would make the
    builder refuse the file at startup, and no script tag names a source of its own (Google's loads on a press)."""
    import re
    path = DASHBOARD.parents[1] / page
    text = path.read_text(encoding="utf-8").replace("\r\n", "\n")
    bodies = re.findall(r"<script(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>", text, re.S)
    policy = page_csp.page_policy(path.read_bytes())
    assert bodies and not re.search(r"<script[^>]*\bsrc\s*=", text)
    assert [w for w in policy.replace(";", " ").split()
            if w.startswith("'sha256-")] == [_sha(b) for b in bodies]


@pytest.mark.parametrize("bad, why", [
    (DOC[: DOC.index("go();")], "never closed"),
    (DOC.replace("</html>", ""), "</html>"),
    (DOC.replace("go();", "go(); <!-- x"), "<!--"),
])
def test_a_file_it_cannot_cover_raises(bad, why):
    with pytest.raises(page_csp.PageParseError, match=why):
        page_csp.page_policy(bad.encode())


def test_bytes_that_are_not_utf8_raise():
    with pytest.raises(page_csp.PageParseError, match="UTF-8"):
        page_csp.page_policy(DOC.encode() + b"\xff")


def test_startup_fails_loudly_on_a_missing_or_broken_file(tmp_path):
    with pytest.raises(FileNotFoundError):
        page_csp.ServedPage(str(tmp_path / "absent.html"))
    broken = tmp_path / "broken.html"
    broken.write_text(DOC[:40])
    with pytest.raises(page_csp.PageParseError):
        page_csp.ServedPage(str(broken))


def _write(path: pathlib.Path, text: str, stamp_ns: int) -> None:
    path.write_text(text, encoding="utf-8", newline="")
    os.utime(path, ns=(stamp_ns, stamp_ns))


def test_the_snapshot_follows_the_file_and_keeps_the_last_good_copy(tmp_path, caplog):
    f = tmp_path / "page.html"
    t0 = 1_800_000_000 * 10**9
    _write(f, DOC, t0)
    page = page_csp.ServedPage(str(f))
    one = page.current()
    assert one.body == DOC.encode() and one.policy == page_csp.page_policy(DOC.encode())
    assert page.current() is one, "an unchanged file must not be re-read"

    v2 = DOC.replace("go();", "go(2);")
    _write(f, v2, t0 + 10**9)
    two = page.current()
    assert two.body == v2.encode(), "the rewrite was not picked up (hashed at startup only?)"
    assert two.policy == page_csp.page_policy(v2.encode()) != one.policy
    assert two.etag != one.etag

    with caplog.at_level(logging.ERROR, logger="foxy.page_csp"):
        _write(f, v2[: len(v2) // 2], t0 + 2 * 10**9)
        assert page.current() is two, "a half-written file replaced the last good copy"
        assert page.current() is two
        f.unlink()
        assert page.current() is two, "a missing file (mid-checkout) must keep the copy"
    assert len([r for r in caplog.records if r.name == "foxy.page_csp"]) == 2, (
        "one error per bad state — the half file, then the missing one — not per request")

    _write(f, DOC, t0 + 3 * 10**9)
    assert page.current().body == DOC.encode(), "a retry after the bad state never happened"
