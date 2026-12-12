"""Per-page Content-Security-Policy for the HTML files the API serves (#430, IR-9).

The middleware's default CSP (`middleware/security.py`) has no `script-src`, so an
HTML injection on a served page ran script with the session. A page served
through `ServedPage` gets instead:

    script-src 'self' 'sha256-…' … [extra sources]; script-src-attr 'none';
    frame-ancestors 'none'; object-src 'none'; base-uri 'self'

— one hash per inline `<script>` in the bytes being served, no 'unsafe-inline',
'unsafe-hashes' or 'unsafe-eval', and no `default-src` (fonts, images, styles and
frames are untouched). `script-src-attr 'none'` is what retires inline `on*=`
handlers; the dashboard delegates them instead.

A hash can never go stale because the bytes and the policy are ONE snapshot: the
file is read once, those bytes' scripts are hashed, and those exact bytes are
served with that policy. Prod and dev2 bind-mount the page's directory, so a
`git pull` changes the file under a running API; the snapshot is re-read when the
file's (size, st_mtime_ns) changes. A re-read that fails — a half-written file
mid-checkout — keeps serving the last good snapshot, bytes and policy together,
and logs once. At startup there is no last good snapshot, so a file that cannot be
read or parsed raises: never a weaker policy.

Stdlib only and no package-relative imports: the dashboard guards (whose CI job
has no FastAPI) and the hermetic backend tests load this file by path.
"""

from __future__ import annotations

import base64
import email.utils
import hashlib
import logging
import os
from html.parser import HTMLParser
from typing import NamedTuple

log = logging.getLogger("foxy.page_csp")

#: The three directives every response carries (the middleware's default, and
#: the tail of every page policy).
BASE_POLICY = "frame-ancestors 'none'; object-src 'none'; base-uri 'self'"

#: Google Identity Services — the dashboard's one external script. Only the
#: dashboard's routes allow it; measured 2026-09-28 that sign-in needs nothing
#: beyond script-src under this policy (no default-src, so frames are unrestricted).
GSI_CLIENT = "https://accounts.google.com/gsi/client"


class PageParseError(ValueError):
    """The file cannot be turned into a policy that covers it."""


def normalize_newlines(text: str) -> str:
    """What the HTML parser does to its input before any script sees it: CRLF,
    and a lone CR, become LF. The browser hashes the text AFTER this, the dev
    checkout is CRLF and production is LF, so hashing the raw bytes would give
    a different policy on each."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


class _Scripts(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.bodies: list[str] = []
        self.closed_html = False
        self._body: list[str] | None = None

    def handle_starttag(self, tag, attrs):
        # An external script (any src attribute, even empty) is not hashed:
        # it is allowed by 'self' or by an explicit source, or not at all.
        if tag == "script" and not any(k == "src" for k, _ in attrs):
            self._body = []

    def handle_data(self, data):
        if self._body is not None:
            self._body.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self._body is not None:
            self.bodies.append("".join(self._body))
            self._body = None
        elif tag == "html":
            self.closed_html = True


def inline_scripts(html_text: str) -> list[str]:
    """Every inline script body, exactly as the browser will hash it.

    Raises PageParseError when the file cannot be trusted to mean what the
    browser will read: a script still open at the end (a truncated file), no
    closing </html> (likewise), or a `<!--` inside a script — the one sequence
    that moves the browser's tokenizer into states where `</script>` may not
    end the script, and where this parser and the browser could disagree about
    what text a hash covers."""
    parser = _Scripts()
    parser.feed(normalize_newlines(html_text))
    parser.close()
    if parser._body is not None:
        raise PageParseError("an inline <script> is never closed (truncated file?)")
    if not parser.closed_html:
        raise PageParseError("no closing </html> (truncated file?)")
    for i, body in enumerate(parser.bodies):
        if "<!--" in body:
            raise PageParseError(
                f"inline <script> #{i + 1} contains '<!--', where the browser's "
                "script tokenizer and this parser can disagree on where it ends")
    return parser.bodies


def script_hash(body: str) -> str:
    digest = hashlib.sha256(body.encode("utf-8")).digest()
    return "'sha256-" + base64.b64encode(digest).decode("ascii") + "'"


def page_policy(html_bytes: bytes, script_sources: tuple[str, ...] = ()) -> str:
    """The policy for exactly these bytes. Raises on anything it cannot cover."""
    try:
        text = html_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PageParseError(f"not UTF-8: {exc}") from exc
    hashes = [script_hash(b) for b in inline_scripts(text)]
    sources = " ".join(["'self'", *hashes, *script_sources])
    return f"script-src {sources}; script-src-attr 'none'; {BASE_POLICY}"


class Snapshot(NamedTuple):
    sig: tuple[int, int]     # (st_size, st_mtime_ns) of the file that was read
    body: bytes
    policy: str
    etag: str
    last_modified: str


class ServedPage:
    """One HTML file and the policy that covers it, always taken together."""

    def __init__(self, path: str, script_sources: tuple[str, ...] = ()) -> None:
        self.path = path
        self.script_sources = tuple(script_sources)
        self._failed: object = None
        # Startup: no last good snapshot exists, so this raises (fail loudly).
        self._snap = self._read()

    def _read(self) -> Snapshot:
        with open(self.path, "rb") as fh:
            st = os.fstat(fh.fileno())
            body = fh.read()
        policy = page_policy(body, self.script_sources)
        return Snapshot(
            sig=(st.st_size, st.st_mtime_ns),
            body=body,
            policy=policy,
            etag='"' + hashlib.sha256(body).hexdigest() + '"',
            last_modified=email.utils.formatdate(st.st_mtime, usegmt=True),
        )

    def current(self) -> Snapshot:
        """The snapshot to serve now. Re-reads when the file changed; keeps the
        last good one (and logs once per bad state) when the re-read fails."""
        snap = self._snap
        try:
            st = os.stat(self.path)
            sig: object = (st.st_size, st.st_mtime_ns)
        except OSError as exc:
            sig, error = ("unreadable", type(exc).__name__), exc
        else:
            if sig == snap.sig:
                return snap
            try:
                fresh = self._read()
            except (OSError, PageParseError) as exc:
                error = exc
            else:
                self._snap, self._failed = fresh, None
                return fresh
        if sig != self._failed:
            self._failed = sig
            log.error("%s changed and cannot be served (%s); still serving the "
                      "previous copy with its own policy, will retry",
                      self.path, error)
        return snap
