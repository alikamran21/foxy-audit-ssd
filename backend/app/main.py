"""Foxy Audit backend — FastAPI ingestion service + admin platform.

Three surfaces, sharing ONE backend + ONE database, split at the ASGI layer so a
customer credential can NEVER satisfy a staff route and vice-versa:

  * customer_api  — the SDK ingest + customer dashboard (/v1/*, /dashboard). Its
                    own SessionMiddleware (cookie `session`) + customer CORS.
  * admin_api     — the internal admin site ("site 3"), mounted at /admin so its
                    paths are /admin/v1/*. Its OWN SessionMiddleware (cookie
                    `foxy_staff_session`, a DISTINCT secret), admin CORS, and an IP
                    allow-list guard. require_staff/require_platform_role gate it.
  * root `app`    — a bare parent that only mounts the two above. Kept middleware-
                    free so the two sub-apps' session cookies never nest/collide
                    (two SessionMiddleware on one app both write scope["session"]).

Routes: each is declared in its router under `routers/`; the two tuples below say
which site mounts which router (#507: a hand list of endpoints here fell behind).
  customer_api: auth_human, auth_google, health, logs, verify, passport, keys,
                billing, policies, analytics, coverage, anchors, leads, consent,
                terms, account, badge, webhooks, sso, systems, reviews, proof,
                company_profile (L66, the Company profile), internships (lane
                intern, the internships page's applications); and here,
                GET /dashboard and GET /redeem (the dashboard page, to a session only)
                and GET /login (the sign-in's own page, L25).
  admin_api:    auth_staff, admin_orgs, admin_staff, admin_stats, admin_data,
                admin_inbox, admin_health, admin_grading, admin_anchors,
                admin_alerts, admin_config, admin_billing, admin_security,
                admin_audit_view, admin_leads, admin_notifications,
                admin_campaigns, admin_internships (lane intern: the applications,
                superadmin only), all under /admin; and here, the console page (to a
                staff session only) and GET /admin/login (its sign-in's own page).

L25 · #608 (the owner, 2026-10-24 and 26): each app page goes only to a live session;
every other request is sent to its sign-in, a page of its own, with the address it
asked for in `next` (page_gate.py says where, these routes who).
"""

from __future__ import annotations

import logging
import os
import subprocess
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, RedirectResponse, Response
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from . import auth, page_csp, page_gate
from .config import get_settings
from .db import get_db
from .middleware.admin_guard import AdminIPAllowlistMiddleware
from .middleware.csrf import CSRFMiddleware
from .middleware.security import BodySizeLimitMiddleware, SecurityHeadersMiddleware
from .middleware.traffic import TrafficMiddleware
from .models import Organization
from .observability import RequestIdMiddleware, configure_logging
from .routers import (
    account, admin_anchors, admin_alerts, admin_audit_view, admin_billing, admin_campaigns, admin_config, admin_data, admin_grading, admin_health,
    admin_inbox, admin_leads, admin_notifications, admin_orgs, admin_security, admin_staff, admin_stats, analytics, anchors,
    auth_google, auth_human, auth_staff, badge, billing, company_profile, consent, health, keys, leads, logs,
    passport, policies, proof, reviews, sso, systems, terms, verify, webhooks, coverage, internships, admin_internships,
)

_settings = get_settings()


# The web dashboard (foxy-audit-premium.html) is served same-origin at /dashboard
# so the human login session cookie works with no CORS/BFF. The file lives in
# foxy-dashboard/ at the repo root (local dev); every container names it by
# FOXY_DASHBOARD_HTML, its folder mounted (L25: the sign-in, login.html, is read beside it).
def _find_dashboard_html() -> str:
    here = os.path.dirname(__file__)  # backend/app
    candidates = [os.environ.get("FOXY_DASHBOARD_HTML")] + [
        os.path.abspath(os.path.join(here, "..", "..", "foxy-dashboard",
                                     "foxy-audit-premium.html")),               # repo (dev)
    ]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return candidates[-1]  # last resort — ServedPage then fails startup, loudly


def _dashboard_page() -> page_csp.ServedPage:
    """The dashboard's bytes and the script-src that covers them, as one snapshot
    (#430). Raises at startup if the file cannot be read or parsed — the page is
    never served under a weaker policy. No external script: Google Identity's,
    the one it had, went with the sign-in to login.html (L25, #608)."""
    return page_csp.ServedPage(_find_dashboard_html())


_DASHBOARD_PAGE = _dashboard_page()


def _page_response(page: page_csp.ServedPage, *, no_store: bool = False) -> Response:
    """Serve the snapshot's bytes with the snapshot's policy — never one read's
    policy with another read's bytes. The explicit header wins over the security
    middleware's default (it uses setdefault). ETag and Last-Modified as
    FileResponse sent them; the ETag is taken from the bytes, so it changes
    whenever they do. L25 · `no_store` for a page sent only to a session: a browser
    must ask the server for it every time (never reuse it from its cache, never
    restore it from the back/forward cache after a sign-out)."""
    snap = page.current()
    headers = {"Content-Security-Policy": snap.policy, "ETag": snap.etag, "Last-Modified": snap.last_modified}
    if no_store:
        headers["Cache-Control"] = "no-store"
    return Response(content=snap.body, media_type="text/html", headers=headers)


# The ops console (foxy-adminpage/index.html) is served same-origin at /admin/ so
# the staff session cookie (Path=/admin) works with no CORS. Found as the dashboard
# is: FOXY_ADMIN_HTML in a container, else the repo's.
def _find_admin_html() -> str:
    here = os.path.dirname(__file__)  # backend/app
    candidates = [os.environ.get("FOXY_ADMIN_HTML")] + [
        os.path.abspath(os.path.join(here, "..", "..", "foxy-adminpage",
                                     "index.html")),                             # repo (dev)
    ]
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return candidates[-1]  # last resort — ServedPage then fails startup, loudly


def _admin_page() -> page_csp.ServedPage:
    """The ops console's bytes and the script-src that covers them, as one
    snapshot (#430 part 2) — the dashboard's mechanism with NO external source:
    the console loads no script from anywhere else. Raises at startup if the file
    cannot be read or parsed; the staff session is never served a weaker policy."""
    return page_csp.ServedPage(_find_admin_html())


_ADMIN_PAGE = _admin_page()


def _login_page(app_page: page_csp.ServedPage, script_sources: tuple[str, ...] = ()) -> page_csp.ServedPage:
    """L25 · #608 · a sign-in's own page, login.html, read from the folder its app page is read from: the repo's in
    development, the mounted folder in a container (prod, dev2 and the local compose mount the folders). Raises at
    startup, as the app pages do, if it cannot be read or parsed."""
    return page_csp.ServedPage(os.path.join(os.path.dirname(app_page.path), "login.html"), script_sources)


# the customer sign-in carries Google Identity's script, as the dashboard's gate did; the staff one loads none
_LOGIN_PAGE = _login_page(_DASHBOARD_PAGE, (page_csp.GSI_CLIENT,))
_ADMIN_LOGIN_PAGE = _login_page(_ADMIN_PAGE)


def _gated(request: Request, live, page: page_csp.ServedPage, login: str, pages: tuple[str, ...],
           home: str) -> Response:
    """L25 · #608 · the app page to a live session; any other request to its sign-in (a 302 to a path on this
    site, never built from the Host header), and so does one that carries a marker the sign-in acts on (a reset
    link's token, an older desktop's handoff, an SSO code step), signed in or not: a link already in an inbox
    keeps working. Neither answer is cached. The path and the query are the routed ones (`scope`), as the CSRF
    middleware reads them.

    L27 · #614 · `live` is asked (a function of no arguments) only when the answer could send the page: a marker the
    sign-in acts on goes there signed in or not, and reading the session for it was a wasted read (on the staff side,
    `require_staff`'s `last_seen_at` commit). The query is read as UTF-8, the encoding a browser sends a raw letter
    in: as latin-1, `offer=café` came out in `next` as mojibake."""
    query = request.scope.get("query_string", b"").decode("utf-8", "replace")
    if not page_gate.lifted(query) and live():
        return _page_response(page, no_store=True)
    where = page_gate.login_location(login, request.scope["path"], query, pages, home)
    return RedirectResponse(where, status_code=302, headers={"Cache-Control": "no-store"})


def _customer_session_live(request: Request, db: Session) -> bool:
    """L25 · who the dashboard's page is sent to: a live session (`auth.session_user`, the question every cookie
    read asks first) whose workspace is not held (`auth.workspace_hold`, L22's one rule for every customer auth
    channel, which `_ensure_org_access` applies as a 403). Not the payment lock and not the IP allow-list: a locked
    workspace is sent its page, which shows the lock, and the allow-list answers the reads. `/v1/auth/me`
    (`require_user`) asks all of this and more, so whenever the sign-in page's own read answers 200 this passes,
    and the two pages never send a visitor back and forth."""
    try:
        user = auth.session_user(request, db)
    except HTTPException:
        return False
    return auth.workspace_hold(db.get(Organization, user.org_id)) is None


def _staff_session_live(request: Request, db: Session) -> bool:
    """L25 · who the console's page is sent to: `auth.require_staff`'s question, the one `/admin/v1/auth/me` asks,
    so the staff sign-in's own read and this gate agree."""
    try:
        auth.require_staff(request, db)
    except (HTTPException, ValueError):   # ValueError: a staff id that is no UUID (a cookie forged with the secret)
        return False
    return True


@asynccontextmanager
async def lifespan(app: FastAPI):
    configure_logging(get_settings().is_prod)   # structured logs + request id (5E)
    # Validate the BYOK key-encryption key at boot (advisory — never crash, never
    # log the value). A present-but-malformed KEK is a deploy typo that would
    # otherwise silently 503 every BYOK save; surface it loudly instead.
    from . import crypto_secrets
    _kek = crypto_secrets.encryption_status()
    if _kek == "malformed":
        logging.getLogger("foxy.startup").error(
            "%s is set but is NOT a valid Fernet key; BYOK key storage will fail "
            "with 503 until this is fixed. (value not logged)",
            crypto_secrets.ENCRYPTION_KEY_ENV)
    elif _kek == "unset":
        logging.getLogger("foxy.startup").info(
            "%s is not set, so BYOK provider keys are disabled on this deployment "
            "(tenants must use Foxy's platform keys or go without an AI judge).",
            crypto_secrets.ENCRYPTION_KEY_ENV)
    try:
        subprocess.run(["alembic", "current"], check=True, capture_output=True)
    except Exception as e:
        # Non-fatal: alembic may not be on PATH (e.g. `python -m uvicorn`, or a
        # container without it). The check is advisory — never crash startup.
        print(f"Warning: alembic current check skipped/failed: {e}")
    yield


async def _validation_error_handler(request, exc: RequestValidationError):
    """422 without echoing the body back.

    FastAPI's default handler puts the REJECTED VALUE in each error as `input`
    — for a list body, the whole item — and that lands in the response body, the
    proxy access log, and any dashboard toast that renders `detail`.

    That echo is old and was harmless while every field it could reflect was
    bounded: charset-locked tags, fixed-length hashes, an allowlisted metadata
    dict. `policy_tag_raw` is the first field whose value can carry content at
    the moment it is REJECTED — a validator only runs because something got that
    far — so `policy=f"hipaa-{mrn}"` came back with the MRN in the 422.

    Fixed generally rather than for that one field: the next validated field
    added here inherits this instead of having to remember it. `loc` and `msg`
    are kept, so a developer still learns which field failed and why — and the
    SDK's degrade probe, which reads the message text, keeps working.

    `ctx` goes too: pydantic puts the offending value there for several error
    types, so keeping it would leave a second door open.
    """
    redacted = [{key: value for key, value in error.items()
                 if key in ("type", "loc", "msg")}
                for error in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": redacted})


async def _session_gone_handler(request, exc: auth.SessionGone):
    """L27 · #614 · a dead session's 401: its sentence unchanged, and beside it the code the pages key on."""
    return JSONResponse(status_code=401, content={"detail": exc.detail, "code": auth.SESSION_GONE_CODE},
                        headers=exc.headers)


async def _workspace_held_handler(request, exc: auth.WorkspaceHeld):
    """L33 · #618 · a held workspace's 403: the hold's sentence unchanged, and beside it the code the dashboard keys on
    to send itself to the sign-in, which says the sentence."""
    return JSONResponse(status_code=403, content={"detail": exc.detail, "code": auth.WORKSPACE_HELD_CODE},
                        headers=exc.headers)


def _rate_limited(request: Request, exc: RateLimitExceeded) -> Response:
    """slowapi's 429, as before, for every route but the SSO callback: that one is a top-level navigation back from
    the identity provider, so it goes to the sign-in, which says the limit in words (L33 · #618, `sso.limited`)."""
    if request.method == "GET" and request.scope.get("path") == sso.CALLBACK_PATH:
        return sso.limited(request)
    return _rate_limit_exceeded_handler(request, exc)


# ───────────────────────────── customer API (site 2) ─────────────────────────
customer_api = FastAPI(title="Foxy Audit", version="0.1.0")
customer_api.state.limiter = logs.limiter
customer_api.add_exception_handler(RateLimitExceeded, _rate_limited)
customer_api.add_exception_handler(RequestValidationError, _validation_error_handler)
customer_api.add_exception_handler(auth.SessionGone, _session_gone_handler)
customer_api.add_exception_handler(auth.WorkspaceHeld, _workspace_held_handler)

for _r in (auth_human, auth_google, health, logs, verify, passport, keys, billing, policies,
           analytics, coverage, anchors, leads, consent, terms, account, badge, webhooks, sso,
           systems, reviews, proof, company_profile, internships):
    customer_api.include_router(_r.router, tags=[_r.__name__.rsplit(".", 1)[-1]])


@customer_api.get("/")
def customer_root():
    return {"service": "foxy-audit", "status": "ok"}


_CUSTOMER = (page_gate.CUSTOMER_LOGIN, page_gate.CUSTOMER_PAGES, page_gate.CUSTOMER_HOME)
_STAFF = (page_gate.STAFF_LOGIN, page_gate.STAFF_PAGES, page_gate.STAFF_HOME)


@customer_api.get("/dashboard")
def dashboard(request: Request, db: Session = Depends(get_db)):
    """Serve the premium web dashboard (same-origin with the customer API) to a live session; everyone else
    goes to the sign-in (L25)."""
    return _gated(request, lambda: _customer_session_live(request, db), _DASHBOARD_PAGE, *_CUSTOMER)


@customer_api.get("/redeem")
def redeem_landing(request: Request, db: Session = Depends(get_db)):
    """Serve the same dashboard file for an evaluation link (/redeem?offer=…).

    The dashboard is served by explicit routes rather than a catch-all, so the
    link needs its own one. The page reads ?offer= on boot and offers the redeem.
    L25 (D1): to a session only; without one, the sign-in, which keeps the offer
    in `next` and adds one line to create a workspace with it.
    """
    return _gated(request, lambda: _customer_session_live(request, db), _DASHBOARD_PAGE, *_CUSTOMER)


@customer_api.get("/login")
def login_page():
    """L25 · #608 · the customer sign-in, a page of its own (login.html), under its own policy: Google Identity's
    script is its one external source. Sent to anyone; the page itself sends a visitor already signed in on."""
    return _page_response(_LOGIN_PAGE)


# Middleware runs outermost-last: SessionMiddleware is added LAST so it wraps (runs
# before) TrafficMiddleware — the traffic row can then read the logged-in session.
customer_api.add_middleware(TrafficMiddleware, site="app")
customer_api.add_middleware(
    CORSMiddleware,
    allow_origins=_settings.get_cors_origins(),
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)
customer_api.add_middleware(
    SessionMiddleware,
    secret_key=_settings.session_secret,
    session_cookie="session",
    https_only=_settings.is_prod,          # was hardcoded False — now TLS-only in prod
    same_site="lax",
    # Cookie lives up to the remember-me ceiling (30d); the per-session user_sessions.expires_at is
    # the authoritative gate (12h for non-remember, 30d for remember-me) — see require_user (P3).
    max_age=_settings.session_remember_max_age,
)
# Double-submit CSRF for cookie-authenticated dashboard actions (Bearer/SDK exempt).
customer_api.add_middleware(CSRFMiddleware, secure=_settings.is_prod)
# Body-size cap + security headers (headers added last → outermost, on every response). (5B.6)
customer_api.add_middleware(BodySizeLimitMiddleware)
customer_api.add_middleware(SecurityHeadersMiddleware)
customer_api.add_middleware(RequestIdMiddleware)   # outermost: assign/echo X-Request-ID first


# ────────────────────────────── admin API (site 3) ───────────────────────────
admin_api = FastAPI(title="Foxy Audit Admin", version="0.1.0")
admin_api.state.limiter = auth_staff.limiter
admin_api.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
# The admin API takes bodies too and the echo is the same mechanism. Staff input
# is not safer input — an operator pastes a customer's identifier into a form.
admin_api.add_exception_handler(RequestValidationError, _validation_error_handler)
admin_api.add_exception_handler(auth.SessionGone, _session_gone_handler)   # L27 · the console keys on it too

for _r in (auth_staff, admin_orgs, admin_staff, admin_stats, admin_data, admin_inbox,
           admin_health, admin_grading, admin_anchors, admin_alerts, admin_config,
           admin_billing, admin_security, admin_audit_view, admin_leads, admin_notifications,
           admin_campaigns, admin_internships):
    admin_api.include_router(_r.router, tags=[_r.__name__.rsplit(".", 1)[-1]])


@admin_api.get("/")
def admin_console(request: Request, db: Session = Depends(get_db)):
    """Serve the ops console UI (same-origin with the admin API) to a live staff session; everyone else goes to
    the staff sign-in (L25)."""
    return _gated(request, lambda: _staff_session_live(request, db), _ADMIN_PAGE, *_STAFF)


@admin_api.get("/login")
def admin_login_page():
    """L25 · #608 · the staff sign-in, a page of its own (foxy-adminpage/login.html), under its own policy: no
    external source. Sent to anyone the IP allow-list lets in; the page itself sends staff already signed in on (their
    SameSite=Strict cookie is not sent on a link followed from another site, and the page's own read carries it)."""
    return _page_response(_ADMIN_LOGIN_PAGE)

admin_api.add_middleware(TrafficMiddleware, site="admin")
admin_api.add_middleware(
    CORSMiddleware,
    allow_origins=_settings.get_admin_cors_origins(),   # SEPARATE from customer origins
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)
# DISTINCT cookie name + secret + strict SameSite + host-scoped Domain/Path so the
# staff cookie is never sent to the customer origin and a customer cookie can never
# satisfy require_staff.
admin_api.add_middleware(
    SessionMiddleware,
    secret_key=_settings.staff_session_secret,
    session_cookie="foxy_staff_session",
    https_only=_settings.is_prod,
    same_site="strict",
    max_age=_settings.staff_session_max_age,
    path="/admin",
    domain=(_settings.staff_cookie_domain or None),
)
# Double-submit CSRF for cookie-authenticated admin actions.
admin_api.add_middleware(CSRFMiddleware, secure=_settings.is_prod)
# IP allow-list guard blocks before auth/routing (just inside the header/size layer).
admin_api.add_middleware(AdminIPAllowlistMiddleware)
admin_api.add_middleware(BodySizeLimitMiddleware)
admin_api.add_middleware(SecurityHeadersMiddleware)
admin_api.add_middleware(RequestIdMiddleware)   # outermost: assign/echo X-Request-ID first


# ───────────────────────────────── root app ──────────────────────────────────
# Bare parent: mounts only, no middleware (so the two session cookies never nest).
app = FastAPI(title="Foxy Audit (root)", version="0.1.0", lifespan=lifespan)
app.mount("/admin", admin_api)   # must precede the "/" mount so /admin/* wins
app.mount("/", customer_api)
