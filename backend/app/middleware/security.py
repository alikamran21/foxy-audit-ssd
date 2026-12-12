"""Security-response headers + a request body-size cap (Phase 5 · 5B.6).

Both are registered on the customer AND admin sub-apps (main.py). SecurityHeaders
is added last so it runs OUTERMOST and its headers land on every response —
including the 413 the size cap returns and the 403 the admin IP-allowlist returns.
"""

from __future__ import annotations

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import PlainTextResponse

from ..config import get_settings
from ..page_csp import BASE_POLICY


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Defensive response headers. The CSP set here is the DEFAULT, and it has no
    script-src: frame-ancestors/object-src/base-uri block clickjacking, plugin
    injection and <base> hijacking on every response. The two HTML pages replace
    it with a per-page policy built from the bytes they serve — script-src 'self'
    + one sha256 per inline script, script-src-attr 'none' (app/page_csp.py,
    #430): the dashboard's routes (`/dashboard`, `/redeem`) and the admin console's
    `/admin/` (no external source at all); since L25 (#608) the two sign-in pages
    too, `/login` (Google Identity's script, its one external source) and
    `/admin/login` (none). The
    explicit header wins because this uses setdefault; every API route on either
    app keeps the default. HSTS only in prod (it must not be sent over the
    plain-HTTP dev origin)."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        h = response.headers
        h.setdefault("X-Frame-Options", "DENY")
        h.setdefault("X-Content-Type-Options", "nosniff")
        h.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        h.setdefault("Content-Security-Policy", BASE_POLICY)
        if get_settings().is_prod:
            h.setdefault(
                "Strict-Transport-Security", "max-age=63072000; includeSubDomains"
            )
        return response


# P6c · Paths whose body is legitimately larger than a JSON payload, with the cap
# that applies instead of the global one.
#
# max_request_bytes is 2 MB, which is generous for JSON and too small for a photo.
# Without this the avatar route's own 5 MB cap would be unreachable — every upload
# over 2 MB would be refused here first, with a generic "Request body too large"
# instead of the endpoint's "image must be 5 MB or smaller". The limit is not
# loosened globally: raising max_request_bytes would also raise it for
# /v1/logs/batch, which is the unbounded ingest path this middleware exists for.
#
# This is a ceiling, not the check. The route still enforces 5 MB itself with a
# BOUNDED READ, because Content-Length is a claim the client makes and this
# middleware can only ever act on the claim.
#
# Lane intern part B (D5) · an internship application carries two files of 5 MB each at most, the answers and the
# multipart framing: 11 MiB on that one path. Its route reads the form only after slowapi has counted the request,
# so a body there must say its length: one that does not is refused 411 here, before it is read
# (_LENGTH_REQUIRED), because the ceiling can only act on a declared length.
_BODY_LIMIT_OVERRIDES = {
    "/v1/account/avatar": 5 * 1024 * 1024,
    "/v1/internships": 11 * 1024 * 1024,
}
_LENGTH_REQUIRED = frozenset({"/v1/internships"})


class BodySizeLimitMiddleware(BaseHTTPMiddleware):
    """Reject requests whose declared Content-Length exceeds max_request_bytes with
    413, before the body is read — a cheap anti-DoS guard on the unbounded ingest
    path (`/v1/logs/batch` had no cap)."""

    async def dispatch(self, request: Request, call_next):
        cl = request.headers.get("content-length")
        if cl is None and request.method == "POST" and request.scope["path"] in _LENGTH_REQUIRED:
            return PlainTextResponse("Length required", status_code=411)
        if cl is not None:
            # ⚠ #262 · keyed on `scope["path"]`, the RAW routed path. This is not
            # an authorization gate, so it was decided on its own merits: the
            # dict above is keyed by ROUTE, and the route is what `scope["path"]`
            # names. `request.url.path` is rebuilt from the client's `Host`
            # header (PYSEC-2026-161), which would let a caller pick which
            # ceiling applies to a request going somewhere else —
            # `Host: h/v1/account/avatar?` on `POST /v1/logs/batch` reconstructs
            # to exactly `/v1/account/avatar` and lifts ingest's cap from 2 MB to
            # 5 MB — and, the other way, a `Host` ending `#` empties the path so
            # a genuine 3 MB avatar meets the 2 MB default and 413s. Measured
            # identical to the old expression for every well-formed request, on
            # both the customer mount and /admin.
            limit = _BODY_LIMIT_OVERRIDES.get(
                request.scope["path"], get_settings().max_request_bytes)
            try:
                if int(cl) > limit:
                    return PlainTextResponse("Request body too large", status_code=413)
            except ValueError:
                pass
        return await call_next(request)
