"""Google SSO for the web dashboard + sales site — POST /v1/auth/google.

Unified login-or-provision over a Google ID token (Google Identity Services on the
frontend hands us a signed JWT; we verify it server-side). A verified Google
identity either logs into an existing account (matched by google_sub, else by a
single verified email) or provisions a fresh free-tier org, locked until it buys a
plan or staff approve a demo (P2, as `/v1/signup`). Issues the same signed
cookie session as password login.

#502 · the owner, 2026-10-15: linking on a verified email stays, safely. An account
already linked to a DIFFERENT Google account is refused, never re-linked. A user who
turned on Foxy MFA gets the password step's answer (`mfa_required` and a challenge)
and finishes at `POST /v1/auth/mfa`; a new link for them is written only when that
code passes.

L43 · #584 (the owner, 2026-10-30): a Google sign-up accepts the terms. Both pages that can create a workspace here
(the homepage's dialog and the sign-in page) hold the Google button until an "I agree to the Terms of Service and
Privacy Policy" box is ticked, and send `terms_accepted` with the credential. A press that would create a workspace
without it creates nothing and says why; with it, the acceptance is written (`terms_acceptances`, source `google`)
in the transaction that creates the workspace. A sign-in to an existing workspace records nothing new.

Feature-flagged: if google_oauth_client_id is unset the endpoint returns 503.
"""

from __future__ import annotations

import secrets

import bcrypt
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import account_audit, login_history, mfa, oidc
from ..auth import (_leave_app_role, _scope_org, current_pepper_id, hash_key, require_step_up_user, require_user,
                    unusable_legacy_hash)

from ..config import get_settings
from ..db import get_db
from ..models import ApiKey, MarketingLead, Organization, User
from .auth_human import (PENDING_GOOGLE_LINK, _establish_session, _record_login_and_alert, _refuse_closed_sign_in,
                         stage_code_step)
from . import terms
from .logs import limiter

router = APIRouter()

#: #502 · the refusal when the email matches an account linked to another Google account.
OTHER_GOOGLE_DETAIL = ("This account is linked to a different Google account. Sign in with that Google account, "
                       "or with your password.")

#: L43 · #584 · the refusal when a press that would create a workspace came without the terms box ticked (a page from
#: before the box, or a caller that is not one of the two pages)
TERMS_NOT_ACCEPTED = ("To create an account with Google, tick the box to agree to the Terms of Service and Privacy "
                      "Policy, then press Sign in with Google again.")


class GoogleAuthRequest(BaseModel):
    credential: str          # the Google ID token (JWT) from Google Identity Services
    terms_accepted: bool = False   # L43 · #584 · the page's terms box, ticked; read only when a workspace is created


@router.get("/v1/auth/google/config")
def google_config():
    """Public: the OAuth client id the frontend needs to render the Google button.
    Empty string = feature off, so the button hides itself."""
    return {"client_id": get_settings().google_oauth_client_id}


def _verify_google_token(credential: str, client_id: str) -> dict:
    """Verify a Google ID token and return its claims. Checks signature (Google
    JWKS), audience == client_id, issuer, and expiry. Raises on any failure.
    Isolated so tests can stub it without a real Google round-trip."""
    from google.auth.transport import requests as g_requests
    from google.oauth2 import id_token
    return id_token.verify_oauth2_token(credential, g_requests.Request(), client_id)


def _provision_google_org(db: Session, email: str, name: str | None, sub: str) -> User:
    """Create a fresh free-tier org + admin for a first-time Google user. Mirrors
    /v1/signup but passwordless + email pre-verified (no set-password email)."""
    plaintext_key = "foxy_sk_" + secrets.token_hex(24)
    # The SECOND free-signup door, and it has to answer the access question the
    # same way `/v1/signup` does (P2, 2026-10-14): created locked, free with no
    # approval, and the 7-day clock left unstarted until staff approve a demo.
    # A lock that only the email door applied would be no lock: anyone refused
    # there signs in with Google instead.
    org = Organization(
        name=((name or email).strip() or email)[:255],
        api_key_hash=unusable_legacy_hash(),       # #580 · the key lives in its peppered row below
        plan_tier="free", contact_email=email,
        approval_status=None, trial_ends_at=None,
        monthly_log_quota=get_settings().quota_for("free"))
    db.add(org)
    db.flush()
    db.add(ApiKey(org_id=org.id, name="primary",
                  key_prefix=plaintext_key[:11] + "…" + plaintext_key[-4:],
                  key_hash=hash_key(plaintext_key), status="active",
                  pepper_id=current_pepper_id()))
    placeholder = bcrypt.hashpw(secrets.token_urlsafe(32).encode(), bcrypt.gensalt()).decode()
    admin = User(org_id=org.id, email=email, password_hash=placeholder,
                 role="admin", google_sub=sub)
    db.add(admin)
    lead = db.execute(select(MarketingLead).where(
        func.lower(MarketingLead.email) == email,
        MarketingLead.status != "churned")).scalars().first()
    if lead is not None:
        lead.status, lead.converted_org_id = "converted", org.id
    db.flush()
    # L43 · #584 · the terms box the page held the button behind, recorded with the workspace, in its transaction. The
    # table is FORCE-RLS (posture A), so the write is scoped to the new workspace first, as `_establish_session` scopes
    # its own insert; the versions and the source are the server's, as the welcome page's route writes them.
    # L44 · #639 · through `terms.record_acceptance`, and the scope ends with the write: the door goes on (the closed
    # sign-in check, the commit) as the session's own role, as every other door does before its session.
    _scope_org(db, org.id)
    terms.record_acceptance(db, org.id, "google")
    _leave_app_role(db)
    return admin


@router.post("/v1/auth/google")
@limiter.limit("10/minute")
def google_auth(payload: GoogleAuthRequest, request: Request, db: Session = Depends(get_db)):
    client_id = get_settings().google_oauth_client_id
    if not client_id:
        raise HTTPException(status_code=503, detail="Google sign-in is not configured")
    try:
        claims = _verify_google_token(payload.credential, client_id)
    except Exception:                        # noqa: BLE001 — any verification failure = reject
        raise HTTPException(status_code=401, detail="Invalid Google token")

    email = (claims.get("email") or "").strip().lower()
    sub = claims.get("sub")
    # #580 · `oidc.email_verified`, the rule company SSO reads too: `not in (True, "true")` let `1` through.
    if not email or not sub or not oidc.email_verified(claims):
        raise HTTPException(status_code=401, detail="Google account email is not verified")

    # 1) already linked → unambiguous.
    user = db.execute(select(User).where(User.google_sub == sub)).scalars().first()
    link = False
    if user is None:
        # 2) match by email. Emails are unique only *within* an org, so link only
        #    when exactly one usable account matches; refuse to guess otherwise.
        candidates = db.execute(select(User).where(User.email == email)).scalars().all()
        usable = [u for u in candidates if not u.disabled]
        if len(usable) == 1:
            user = usable[0]
            # #502 · a link held by another Google account is never replaced: this sub matched no user above, so
            # any link the account has is a different one.
            if user.google_sub is not None:
                raise HTTPException(status_code=403, detail=OTHER_GOOGLE_DETAIL)
            link = True                              # link Google to the existing account
        elif len(usable) > 1:
            raise HTTPException(status_code=409,
                                detail="Multiple accounts use this email: sign in with your password")
        elif candidates:                             # all matches disabled
            raise HTTPException(status_code=403, detail="Account disabled")
        else:
            # 3) brand-new Google user → provision a free org (self-serve signup), only with the terms accepted
            if not payload.terms_accepted:
                raise HTTPException(status_code=400, detail=TERMS_NOT_ACCEPTED)
            user = _provision_google_org(db, email, claims.get("name"), sub)

    if user.disabled:
        raise HTTPException(status_code=403, detail="Account disabled")
    org = db.get(Organization, user.org_id)
    # #580 (code review) · a workspace whose row is gone is refused as deleted, as the SSO callback and the code step
    # (`auth_human.mfa_verify`) refuse it; it went on toward a code or a session. #592 · `auth.workspace_hold`.
    # L27 · #614 · and the IP allow-list (`auth.sign_in_refusal`), before any code is sent or link written.
    _refuse_closed_sign_in(request, db, org, email, user)

    if user.mfa_enabled:
        # #502 · the password step's answer, and the same code step finishes it. A new link waits for that code,
        # bound to this challenge in the signed session (`auth_human.mfa_verify` writes it): a Google account that
        # never passes the code cannot take the account's link slot.
        challenge = mfa.issue_code(db, user, user.email)
        # L27 · #614 · D5 · and in the session, as company SSO leaves it: the homepage's Google press has no code step
        # of its own and sends the person to the sign-in's `?sso=code`, which reads it there
        stage_code_step(request, user.email, challenge)
        if link:
            request.session[PENDING_GOOGLE_LINK] = {"user_id": str(user.id), "sub": sub,
                                                    "challenge": mfa.hash_code(challenge)}
        return {"mfa_required": True, "email": user.email, "challenge": challenge}
    if link:
        user.google_sub = sub
    db.commit()
    sid = _establish_session(request, user, db, proved=True)
    _record_login_and_alert(request, user, db, email, sid)
    # No org_id — same rule as password login and MFA (P3 §7.1). Any sign-in
    # path that still handed it back would let the client cache it at sign-in
    # and make the step-up gate on POST /v1/account/org-id decorative.
    return {"email": user.email, "role": user.role}


# ── L33 · D3 (the owner, 2026-10-28; #580) · unlinking Google from your own sign-in ─────────────────────────────────

#: the refusal when the password given is not the account's, which is also what a person who never set one sees:
#: a Google account's password is a random placeholder nobody knows, so the answer says how to set one first
UNLINK_NEEDS_PASSWORD = ("That is not this account's password. Unlinking Google leaves your password as your way in, "
                         "so it has to be one you know. If you have never set one, set it first: under Change "
                         "password, choose \"Don't know your current password?\" and we will email you a link. Then "
                         "unlink Google.")
UNLINK_NOT_LINKED = "No Google account is linked to this sign-in."


class GoogleUnlinkRequest(BaseModel):
    password: str


@router.post("/v1/auth/google/unlink", dependencies=[Depends(require_step_up_user)])
@limiter.limit("10/minute")
def google_unlink(payload: GoogleUnlinkRequest, request: Request, user: User = Depends(require_user),
                  db: Session = Depends(get_db)):
    """A signed-in person unlinks their own Google sign-in. Asked as Settings asks its other sign-in changes (turning
    2FA off): an emailed step-up code (`require_step_up_user`) and the account's password.

    REFUSED WHEN IT WOULD LEAVE NO WAY IN. With Google gone the password is the way in, and nothing on the row says
    whether one was ever set: a Google sign-up stores a random placeholder hash (`_provision_google_org`), which no
    column tells apart from a chosen password. So the password is asked for and checked: it matching is the proof a
    way in remains, and a person who never set one cannot match it and is told to set one first (the Settings link
    that emails a reset). No migration and no flag that could go stale.

    Afterwards `google_sub` is NULL, so the next Google sign-in with the account's address links as a first link does
    (`google_auth`, the `link` branch, under MFA through the code step). Recorded in the account's activity
    (`google.unlink`); no e-mail notice, as Settings' other sign-in changes send none."""
    if user.google_sub is None:
        raise HTTPException(status_code=409, detail=UNLINK_NOT_LINKED)
    if not bcrypt.checkpw(payload.password.encode("utf-8"), user.password_hash.encode("utf-8")):
        raise HTTPException(status_code=403, detail=UNLINK_NEEDS_PASSWORD)
    user.google_sub = None
    account_audit.record_account_action(db, org_id=user.org_id, actor_email=user.email, action="google.unlink")
    db.commit()
    return {"status": "google_unlinked"}
