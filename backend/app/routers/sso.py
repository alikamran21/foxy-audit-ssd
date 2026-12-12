"""Enterprise SSO (OIDC) for the customer dashboard (P3 · §H).

Admin config:
  GET/PUT/DELETE /v1/auth/sso/connection   the caller org's OIDC connection

Login flow (opt-in per org — inert until configured):
  POST /v1/auth/sso/discover {email}       is this email's domain SSO? → authorize_url
  GET  /v1/auth/sso/callback               IdP redirect → verify → session → `next` (the dashboard by default)
                                           (MFA on: the emailed code first, → /login?sso=code; refused:
                                           → /login?sso=error, L27)
  GET  /v1/auth/sso/pending                that code step's challenge, or the refusal, for the sign-in page

JIT provisioning: an SSO user is matched by email within the connection's org, or
created there as a member. The email domain must match the connection's domain, so
one org's SSO can never mint a session in another tenant.

#501 · only an address the IdP verified signs in: `email_verified` must be the JSON
`true` or the string "true", the rule Google sign-in reads; anything else, a missing
claim included, is refused. Microsoft Entra ID sends no `email_verified` by default:
whether that needs more is the owner's to decide (no SSO connection existed in
production at the R0 census, 2026-10-06). A deleted or suspended workspace is refused
before any code is sent or session made, as at every other sign-in door.
"""

from __future__ import annotations

import logging
import secrets
import uuid
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import bcrypt
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import account_audit, mfa, oidc, page_gate
from ..auth import require_role, require_step_up_user
from ..config import get_settings
from ..crypto_secrets import (SecretDecryptionError, SecretsNotConfigured, decrypt_secret,
                              encrypt_secret)
from ..db import get_db
from ..models import Organization, SsoConnection, User
from ..urlsafety import assert_public_http_url
from .auth_human import (PENDING_CODE_STEP, PENDING_SSO_REFUSAL, _establish_session, _record_login_and_alert,
                         _refuse_closed_sign_in, pending_code_step, stage_code_step)
from .logs import limiter          # the app's one customer Limiter, as auth_human and auth_google reuse it

router = APIRouter()
log = logging.getLogger("foxy.sso")

# ── #419 · the client secret at rest ──────────────────────────────────────────
#: The envelope's binding. One connection per org (`org_id` is unique), so the
#: org and this label name exactly one secret.
SSO_SECRET_LABEL = "sso"


def sso_client_secret(conn: SsoConnection) -> str:
    """THE way to read a connection's client secret: decrypt
    `client_secret_key_enc`, else raise. Raises SecretDecryptionError /
    SecretsNotConfigured; the value is for the token exchange only — never log or
    return it. #423 · 0094 dropped the legacy plaintext column it fell back to."""
    if conn.client_secret_key_enc:
        return decrypt_secret(conn.client_secret_key_enc, conn.org_id, SSO_SECRET_LABEL)
    raise SecretDecryptionError("this SSO connection holds no client secret")


def sso_has_secret(conn: SsoConnection) -> bool:
    """Whether a secret is stored — without decrypting it."""
    return bool(conn.client_secret_key_enc)


def _secrets_unavailable() -> HTTPException:
    return HTTPException(
        status_code=503,
        detail="SSO client secret encryption is not configured on this deployment")


def _domain(email: str) -> str:
    return email.strip().lower().rsplit("@", 1)[-1] if "@" in email else ""


def _callback_url(request: Request) -> str:
    return str(request.base_url).rstrip("/") + "/v1/auth/sso/callback"


#: #501 · the callback refuses an address the IdP has not verified, in words the person can act on.
UNVERIFIED_EMAIL_DETAIL = ("Your identity provider has not verified this email address, so it cannot be used to "
                           "sign in. Ask your administrator to check your SSO settings.")

#: #501 · the callback leaves a code step in the customer session (`auth_human.stage_code_step`, key
#: `PENDING_CODE_STEP`), a cookie signed with SESSION_SECRET, HttpOnly and SameSite=lax (Secure in production). The
#: challenge never goes in a URL, where history, Referer and access logs would keep it; the redirect carries only
#: `sso=code`.
#: L27 · #614 · in the same session: where the sign-in goes once it is done (`next`, as `discover` was sent it and
#: `page_gate.safe_next` kept it), and a refusal of the callback (`auth_human.PENDING_SSO_REFUSAL`), for the sign-in
#: page to say in words. The callback is a top-level navigation: before L27 a refusal showed the browser its raw JSON
#: body, and `next` was dropped.
_NEXT_KEY = "sso_next"

#: L27 · the one callback refusal reworded (MAIN's D2): "invalid SSO state" said nothing a person could act on. The
#: state is gone or different when the sign-in took too long, ran twice, or began in another browser.
STATE_LOST_DETAIL = "Your company sign-in timed out or was started in another browser. Sign in again."


def _next(raw: object) -> str:
    """`raw` as an app page on the customer's site a finished SSO sign-in may go to, or the dashboard."""
    return page_gate.safe_next(raw, page_gate.CUSTOMER_PAGES, page_gate.CUSTOMER_HOME)


def _sign_in_step_url(url: str, nxt: str = page_gate.CUSTOMER_HOME, sso: str = "code") -> str:
    """The sign-in's URL with `sso=<sso>` (`code`: the code step; `error`: a refusal to say) and, unless it is the
    app's home, `next` added to its query: the only things the redirect says."""
    parts = urlsplit(url)
    extra = [("sso", sso)] + ([("next", nxt)] if nxt != page_gate.CUSTOMER_HOME else [])
    return urlunsplit(parts._replace(query=urlencode([*parse_qsl(parts.query), *extra])))


def _app_url(dashboard: str, nxt: str) -> str:
    """`nxt` on the dashboard's site (DASHBOARD_URL's origin, never the Host header); the dashboard's own address for
    the home, as before L27."""
    return dashboard if nxt == page_gate.CUSTOMER_HOME else page_gate.origin(dashboard) + nxt


# ── admin config ─────────────────────────────────────────────────────────────

class SsoConnectionIn(BaseModel):
    email_domain: str = Field(max_length=255)
    issuer: str = Field(max_length=512)
    client_id: str = Field(max_length=512)
    client_secret: str = Field(max_length=512)
    active: bool = True


class SsoConnectionOut(BaseModel):
    configured: bool = False
    email_domain: str | None = None
    issuer: str | None = None
    client_id: str | None = None
    active: bool = False
    has_secret: bool = False       # never return the secret itself


@router.get("/v1/auth/sso/connection", response_model=SsoConnectionOut)
def get_connection(admin: User = Depends(require_role("admin")),
                   db: Session = Depends(get_db)):
    c = db.execute(select(SsoConnection).where(SsoConnection.org_id == admin.org_id)).scalar_one_or_none()
    if c is None:
        return SsoConnectionOut(configured=False)
    return SsoConnectionOut(configured=True, email_domain=c.email_domain, issuer=c.issuer,
                            client_id=c.client_id, active=c.active, has_secret=sso_has_secret(c))


# #505 · both writes need step-up, like every other sensitive customer route: an admin session alone pointed the
# workspace at an IdP it controls, and with #501 that signed in as any other admin.
@router.put("/v1/auth/sso/connection", response_model=SsoConnectionOut,
            dependencies=[Depends(require_step_up_user)])
def put_connection(body: SsoConnectionIn,
                   admin: User = Depends(require_role("admin")),
                   db: Session = Depends(get_db)):
    domain = body.email_domain.strip().lower().lstrip("@")
    issuer = body.issuer.strip()
    if "." not in domain or "@" in domain or "/" in domain:
        raise HTTPException(status_code=422, detail="email_domain must be a bare domain, e.g. acme.com")
    # https, and a public destination (#367): `oidc.discover` fetches
    # `<issuer>/.well-known/openid-configuration` from inside the compose
    # network and `exchange_code` POSTs the client secret to whatever that
    # document names. The `https://` prefix test this replaces admitted
    # `https://127.0.0.1`, `https://[::1]` and a name resolving privately.
    # Courtesy check — oidc repeats it at each fetch, which is the control.
    try:
        assert_public_http_url(issuer, https_only=True)
    except ValueError as why:
        raise HTTPException(status_code=422, detail=f"issuer {why}") from None
    c = db.execute(select(SsoConnection).where(SsoConnection.org_id == admin.org_id)).scalar_one_or_none()
    new_secret = body.client_secret.strip()
    if not new_secret:
        if c is None or not sso_has_secret(c):
            raise HTTPException(status_code=422, detail="client_secret is required")
        # Blank on edit keeps the stored secret (#419): it is decrypted here and
        # stored again below, under the same binding.
        try:
            new_secret = sso_client_secret(c)
        except (SecretDecryptionError, SecretsNotConfigured) as exc:
            raise _secrets_unavailable() from exc
    # #419 · stored ONLY as ciphertext bound to (org, "sso"). No KEK: a 503, and
    # nothing is written — the row is not even created.
    try:
        encrypted = encrypt_secret(new_secret, admin.org_id, SSO_SECRET_LABEL)
    except SecretsNotConfigured as exc:
        raise _secrets_unavailable() from exc
    if c is None:
        c = SsoConnection(org_id=admin.org_id)
        db.add(c)
    c.email_domain, c.issuer = domain, issuer
    c.client_id, c.active = body.client_id.strip(), body.active
    c.client_secret_key_enc = encrypted
    account_audit.record_account_action(
        db, org_id=admin.org_id, actor_email=admin.email, action="sso.configure",
        target=domain, detail={"issuer": issuer, "active": body.active})
    # A domain routes to exactly one org's SSO — the global unique index on
    # email_domain enforces that even across tenants (RLS hides other orgs' rows
    # from the pre-check, so we rely on the constraint).
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409,
                            detail="that email domain is already claimed by another workspace")
    db.refresh(c)
    return SsoConnectionOut(configured=True, email_domain=c.email_domain, issuer=c.issuer,
                            client_id=c.client_id, active=c.active, has_secret=True)


@router.delete("/v1/auth/sso/connection", dependencies=[Depends(require_step_up_user)])
def delete_connection(admin: User = Depends(require_role("admin")),
                      db: Session = Depends(get_db)):
    c = db.execute(select(SsoConnection).where(SsoConnection.org_id == admin.org_id)).scalar_one_or_none()
    if c is not None:
        db.delete(c)
        account_audit.record_account_action(
            db, org_id=admin.org_id, actor_email=admin.email, action="sso.remove", target=c.email_domain)
        db.commit()
    return {"status": "removed"}


# ── login flow ───────────────────────────────────────────────────────────────

class DiscoverRequest(BaseModel):
    email: str
    # L27 · where the sign-in goes once it is done: the sign-in page's own `next`; `page_gate.safe_next` decides,
    # whatever its length (a long one goes home, never a 422); the body's own cap (2 MB) bounds it
    next: str | None = None


@router.post("/v1/auth/sso/discover")
def discover_sso(payload: DiscoverRequest, request: Request, db: Session = Depends(get_db)):
    """Does this email's domain use SSO? If so, stash CSRF state+nonce and return
    the IdP authorize URL for the browser to redirect to."""
    domain = _domain(payload.email)
    if not domain:
        return {"sso": False}
    conn = db.execute(select(SsoConnection).where(
        SsoConnection.email_domain == domain, SsoConnection.active.is_(True))).scalar_one_or_none()
    if conn is None:
        return {"sso": False}
    state, nonce = secrets.token_urlsafe(24), secrets.token_urlsafe(24)
    request.session["sso_state"] = state
    request.session["sso_nonce"] = nonce
    request.session["sso_domain"] = domain
    request.session[_NEXT_KEY] = _next(payload.next)
    request.session.pop(PENDING_SSO_REFUSAL, None)   # rework 1 · a new company sign-in ends the last one's refusal
    try:
        url = oidc.build_authorize_url(issuer=conn.issuer, client_id=conn.client_id,
                                       redirect_uri=_callback_url(request), state=state, nonce=nonce)
    except Exception:                        # noqa: BLE001 — discovery/network failure
        raise HTTPException(status_code=502, detail="could not reach the SSO provider")
    return {"sso": True, "authorize_url": url}


@router.get("/v1/auth/sso/callback")
# #501 · it emails a sign-in code now (MFA on), so it is limited, by address as the limiter counts an unknown
# caller. A company signs in through one address, every member, code or not; and each call needs a code from the
# IdP first. So 60 a minute, not login's 10 (code-review).
@limiter.limit("60/minute")
def sso_callback(request: Request, code: str = "", state: str = "",
                 db: Session = Depends(get_db)):
    """IdP redirect target: validate state, exchange the code, verify the id_token,
    match/provision the user in the connection's org, and start a dashboard session.

    L27 · #614 · a done sign-in goes to `next`, checked again here (`safe_next`), and a code step carries it. A
    refusal is kept in the signed session and the browser goes back to the sign-in (`?sso=error`, with `next`),
    which reads it from `/v1/auth/sso/pending` and says it on the form: the person sees words, never JSON."""
    nxt = _next(request.session.pop(_NEXT_KEY, None))
    dashboard = get_settings().dashboard_url or "/dashboard"
    try:
        return _sso_sign_in(request, code, state, db, dashboard, nxt)
    except HTTPException as refused:
        db.rollback()
        return _refused(request, refused.status_code, refused.detail, nxt, dashboard)


#: L33 · #618 · the callback's own path, for the customer app's 429 handler (`main._rate_limited`)
CALLBACK_PATH = "/v1/auth/sso/callback"
#: L33 · #618 · the callback's rate limit, said on the sign-in: slowapi answers it before the route, as JSON
LIMITED_DETAIL = "Too many company sign-ins from this network in the last minute. Wait a minute, then sign in again."


def _refused(request: Request, status: int, detail: object, nxt: str, dashboard: str) -> RedirectResponse:
    """A refused callback, kept in the signed session for the sign-in to say (`sso_pending`), and the browser sent
    there with `?sso=error` and `next`."""
    request.session.pop(PENDING_CODE_STEP, None)
    request.session[PENDING_SSO_REFUSAL] = {"status": status, "detail": detail,
                                            "at": datetime.now(timezone.utc).isoformat()}
    return RedirectResponse(url=_sign_in_step_url(page_gate.login_url(dashboard, page_gate.CUSTOMER_LOGIN),
                                                  nxt, "error"), status_code=303)


def limited(request: Request) -> RedirectResponse:
    """L33 · #618 · the callback's 429, as its other refusals: slowapi refuses before the route runs, so a person
    sent back from their identity provider saw JSON. The customer app's 429 handler hands the callback here; the
    sign-in then says `LIMITED_DETAIL`. The decorator stays on the route (the code census holds every route that
    sends a code to one)."""
    nxt = _next(request.session.pop(_NEXT_KEY, None))
    return _refused(request, 429, LIMITED_DETAIL, nxt, get_settings().dashboard_url or "/dashboard")


def _sso_sign_in(request: Request, code: str, state: str, db: Session, dashboard: str, nxt: str):
    """The callback's sign-in; every refusal raises, for `sso_callback` to send to the sign-in in words."""
    sess_state = request.session.pop("sso_state", None)
    nonce = request.session.pop("sso_nonce", None)
    domain = request.session.pop("sso_domain", None)
    if not code or not state or state != sess_state or not domain:
        raise HTTPException(status_code=400, detail=STATE_LOST_DETAIL)
    conn = db.execute(select(SsoConnection).where(
        SsoConnection.email_domain == domain, SsoConnection.active.is_(True))).scalar_one_or_none()
    if conn is None:
        raise HTTPException(status_code=400, detail="SSO is not configured for this domain")
    # #419 · a secret WE cannot read is our failure, not the user's: a 503, not
    # the exchange's 401, and the IdP is never called with nothing.
    try:
        client_secret = sso_client_secret(conn)
    except (SecretDecryptionError, SecretsNotConfigured):
        log.warning("SSO client secret unavailable for org %s", conn.org_id)
        raise HTTPException(status_code=503, detail="SSO is temporarily unavailable") from None
    try:
        tokens = oidc.exchange_code(issuer=conn.issuer, client_id=conn.client_id,
                                    client_secret=client_secret, code=code,
                                    redirect_uri=_callback_url(request))
        claims = oidc.decode_id_token(tokens["id_token"])
    except Exception:                        # noqa: BLE001
        raise HTTPException(status_code=401, detail="SSO token exchange failed")
    if not oidc.valid_claims(claims, issuer=conn.issuer, client_id=conn.client_id, nonce=nonce or ""):
        raise HTTPException(status_code=401, detail="SSO token verification failed")

    email = (claims.get("email") or "").strip().lower()
    if not email or _domain(email) != domain:
        raise HTTPException(status_code=401, detail="SSO email domain mismatch")
    # #501 · the address must be one the IdP verified (`oidc.email_verified`, #580: the one rule Google sign-in reads
    # too). Without it, an IdP that lets a user set an unverified address on the org's domain made that user any
    # member or admin of the org.
    if not oidc.email_verified(claims):
        raise HTTPException(status_code=401, detail=UNVERIFIED_EMAIL_DETAIL)
    # Rework 1 · the workspace first, as the password, Google and code steps refuse it: no member is provisioned,
    # no code sent and no session made for a deleted or suspended workspace. #580 · nor for a workspace whose row is
    # gone, which the code step (`auth_human.mfa_verify`) answers the same way; it went on to a 500 here.
    # #592 · `auth.workspace_hold`, the rule every door reads. L27 · #614 · and the IP allow-list
    # (`auth.sign_in_refusal`): a refused address gets no member, no code and no session.
    org = db.get(Organization, conn.org_id)
    user = db.execute(select(User).where(
        User.email == email, User.org_id == conn.org_id)).scalar_one_or_none()
    _refuse_closed_sign_in(request, db, org, email, user)   # rework 1 · the member's row, if there is one
    if user is None:                         # JIT provision as a member of the SSO org
        placeholder = bcrypt.hashpw(secrets.token_urlsafe(32).encode(), bcrypt.gensalt()).decode()
        user = User(org_id=conn.org_id, email=email, password_hash=placeholder, role="member")
        db.add(user)
        db.flush()
    if user.disabled:
        raise HTTPException(status_code=403, detail="This account is disabled")
    db.commit()
    if user.mfa_enabled:
        # #501 · the owner, 2026-10-15: a user who turned on Foxy MFA gives the emailed code at SSO sign-in too.
        # The same code and challenge as the password step (`mfa.issue_code`), and the same `POST /v1/auth/mfa`
        # makes the session; no session is made here.
        stage_code_step(request, user.email, mfa.issue_code(db, user, user.email))
        # L25 · the code step is the sign-in's (its own page since #608); L27 · a done sign-in goes on to `next`
        return RedirectResponse(url=_sign_in_step_url(page_gate.login_url(dashboard, page_gate.CUSTOMER_LOGIN), nxt),
                                status_code=303)
    # SSO sign-ins were not being recorded in login history at all, so they were
    # invisible to the admin history view AND could never be recognised as a known
    # device. Record them like every other successful sign-in (P3 §3).
    sid = _establish_session(request, user, db, proved=True)
    _record_login_and_alert(request, user, db, user.email, sid)
    return RedirectResponse(url=_app_url(dashboard, nxt), status_code=303)


def _fresh(kept: object) -> bool:
    """A code step or a refusal kept in the session is said only within the code step's TTL (`mfa.TTL`); rework 2 · the
    refusal ages out with it, or it was answered ahead of any later code step until a new sign-in."""
    try:
        return datetime.now(timezone.utc) - datetime.fromisoformat(kept["at"]) <= mfa.TTL
    except (TypeError, KeyError, ValueError):
        return False


@router.get("/v1/auth/sso/pending")
def sso_pending(request: Request):
    """#501 · the code step the SSO callback (or, L27, the Google step) left in this browser's session, handed to the
    sign-in in a response
    body as the password step hands it. A read that changes nothing (code-review): a cross-site navigation cannot
    spend it and a reload keeps it. It ends with the session the code makes (`_establish_session` clears it), or
    when it is older than the code it came with: then 404 in the words the code step uses for a sign-in that is
    over.

    L27 · #614 · or the refusal the callback left (`auth_human.PENDING_SSO_REFUSAL`), answered with its own status
    and sentence. Read without spending it (rework 1), as the code step is: it ends when a new company sign-in
    starts (`discover`), at a code step (`stage_code_step`), with the session a sign-in makes, and (rework 2) when
    it is older than the code step's TTL."""
    refused = request.session.get(PENDING_SSO_REFUSAL)
    if isinstance(refused, dict) and isinstance(refused.get("detail"), str) and _fresh(refused):
        status = refused.get("status")
        raise HTTPException(status_code=status if isinstance(status, int) and 400 <= status < 600 else 400,
                            detail=refused["detail"])
    # L33 · #618 · no challenge in the answer: the session keeps only its hash, and the code step reads it from the
    # session when the sign-in sends its code without one (`auth_human.pending_code_step_hash`)
    pending = pending_code_step(request)
    if pending is None:
        raise HTTPException(status_code=404, detail=mfa.CHALLENGE_WRONG_DETAIL)
    return {"mfa_required": True, "email": pending["email"]}

