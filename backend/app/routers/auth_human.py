"""Human session auth for the web dashboard.

Email/password login over a signed cookie session (Starlette SessionMiddleware).
This is deliberately a SEPARATE channel from the SDK's `Authorization: Bearer`
machine key (see auth.require_org): browsers get a cookie, the SDK keeps its
header, and the two never collide.
"""

from __future__ import annotations

import hashlib
import logging
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import bcrypt
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import (account_audit, email as email_mod, email_templates as et, handoff_refusals, login_history,
                mfa, password_reset, user_notifications)
from ..auth import (IP_REFUSED_DETAIL, _scope_org, end_user_sessions, grant_step_up,
                    hash_session_token, may_edit_profile, require_org, require_role, require_step_up_user,
                    require_user,
                    sign_in_refusal, step_up_active)
from ..config import get_settings
from ..db import get_db
from ..ip_allow import client_ip
from ..models import (AuthHandoffToken, LoginEvent, Organization, User, UserSession,
                      VerificationCode)
from .logs import limiter          # reuse the app's single Limiter instance
from .logs import org_rate_limit_key, spend, spend_or_refuse

_log = logging.getLogger("foxy.auth_human")

router = APIRouter()

_VALID_ROLES = {"admin", "member"}


def _bcrypt(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


class LoginRequest(BaseModel):
    email: str
    password: str
    remember_me: bool = False     # P3: mint a 30-day device session vs the 12h default


class MeResponse(BaseModel):
    email: str
    role: str
    # NO org_id. P3 §7.1: the workspace id is a sensitive reveal, and it used to
    # ride along here while the dashboard merely masked it in the DOM — the
    # value was already on the wire, so the mask protected nothing. It now comes
    # only from POST /v1/account/org-id, behind an emailed step-up code. The
    # login, MFA and handoff responses dropped it for the same reason: leaving
    # it on any un-gated path would let a client cache it at sign-in and make
    # the gate theatre again.
    mfa_enabled: bool = False
    full_name: str | None = None       # P14: identity — avatar/greeting use this once set
    preferences: dict | None = None    # P14: hide_sensitive_metadata + notification prefs
    # P6c. A BOOLEAN, not the bytes and not a path. The dashboard only needs to
    # know whether to render <img> or the initial fallback; the image itself comes
    # from GET /v1/account/avatar, which is session-scoped and cacheable. Putting
    # base64 here would put a picture on every /me poll and in every log line that
    # ever captures a response body.
    has_avatar: bool = False
    # The ?v= cache-buster the dashboard appends to the image URL, so a fresh
    # upload replaces the old picture at once. A timestamp, not a secret.
    avatar_updated_at: str | None = None
    # L33 · D3 · whether a Google account is linked to this sign-in (`users.google_sub` set), for Settings' Google row
    # and its Unlink. A boolean only: the Google account's id never leaves the server.
    google_linked: bool = False
    # L66 · whether this person may change the Company profile: every admin, and a member an admin granted it to
    # (`auth.may_edit_profile`). Additive; a reader that ignores it reads as before.
    profile_editor: bool = False


class UserListItem(BaseModel):
    id: str
    email: str
    role: str
    disabled: bool
    # L66 · who holds the Company profile's edit right, for the team list's switch (admins always do).
    profile_editor: bool = False


class CreateUserRequest(BaseModel):
    email: str
    role: str = "member"
    password: str | None = None      # omit to auto-generate a temp password


class CreateUserResponse(BaseModel):
    id: str
    email: str
    role: str
    temp_password: str | None = None
    invited: bool = False
    message: str = "Share this temporary password securely. It is shown once."


class ChangePasswordRequest(BaseModel):
    current_password: str
    new_password: str


# A fixed bcrypt hash used to equalize login timing when no user matches the
# email, so an attacker can't distinguish "no such email" from "wrong password"
# by response time — both paths run exactly one bcrypt verify.
_DUMMY_HASH = b"$2b$12$Rz1JAD5efasLHu5D.kolz.QagN8aF7XSazm89wlVY8DJ/cjvNXsrm"


def _establish_session(request: Request, user: User, db: Session,
                       remember: bool = False, *, proved: bool) -> uuid.UUID:
    """Make the dashboard session. #421 · `proved` HAS NO DEFAULT, so every session site says whether its sign-in
    proved the person (R2): a password (after its code under MFA), Google, company SSO, or a handoff that passed
    the code. Only a proved sign-in moves `users.last_verified_login_at`, which the handoff's 7-day rule reads; a
    handoff that needed no code must not, or the SDK key could keep its own admin fresh forever.

    L27 · #614 · every door asks `auth.sign_in_refusal` before it gets here; this asks again, so no door can make a
    session the workspace refuses (an address off its IP allow-list, a held workspace)."""
    _refuse_closed_sign_in(request, db, db.get(Organization, user.org_id), user.email, user)
    request.session.clear()   # rotate: drop any pre-existing (planted) session
    request.session["user_id"] = str(user.id)
    request.session["org_id"] = str(user.org_id)
    request.session["role"] = user.role
    # P3: mint a DB-backed device session (remember-me + active-devices + revoke). Scope RLS to the
    # user's org FIRST so the org_isolation WITH CHECK passes on INSERT; expires_at is the real gate.
    settings = get_settings()
    ttl = settings.session_remember_max_age if remember else settings.session_max_age
    token = secrets.token_urlsafe(32)
    now = datetime.now(timezone.utc)
    _scope_org(db, user.org_id)
    session_id = uuid.uuid4()
    db.add(UserSession(
        id=session_id, user_id=user.id, org_id=user.org_id,
        token_hash=hash_session_token(token),
        ip=(client_ip(request) or "")[:64] or None,
        user_agent=(request.headers.get("user-agent") or "")[:400] or None,
        created_at=now, last_seen_at=now, expires_at=now + timedelta(seconds=ttl),
    ))
    if proved:
        user.last_verified_login_at = now
    db.commit()
    request.session["session_token"] = token
    return session_id


def _record_login_and_alert(request: Request, user: User, db: Session, email: str,
                            session_id: uuid.UUID | None = None) -> None:
    """Record the successful attempt, then stage a new-device alert if warranted.

    The new-device question is asked BEFORE the attempt is recorded — otherwise
    this login is already in the history and matches itself, and no device is
    ever new. The alert is only STAGED here — a durable `notifications` row —
    and sent by the worker's notifications sweep, so a slow mail provider
    cannot delay or fail a sign-in (P3 §3). Not an in-process queue (#398):
    this route runs in the API container and the sweep in the worker's, so a
    queue filled here was never drained and the e-mail never went."""
    ua = (request.headers.get("user-agent") or "")[:256]
    try:
        # #361 · answered from known_devices (a peppered hash of UA-family +
        # IP-class), not from the 30-day login_events; the IP is used for its
        # /24 only and is never stored by this call.
        new_device = login_history.is_new_device(db, user, ua, client_ip(request))
    except Exception:                       # noqa: BLE001 — never break a login
        # #391 · swallowed, but SAID. The first cut of #361's ip_class raised on
        # every IPv4 client and this branch turned the alert off silently for
        # all of them; only a row-count assertion noticed. The sign-in still
        # succeeds; the log now carries the traceback.
        _log.exception("new-device check failed; sign-in continues without the alert")
        db.rollback()
        new_device = False
    login_history.record(db, request, email, True, user)
    if new_device:
        # The IP and browser are on the session row `session_id` names; the
        # sweep reads them there, so the org-wide row carries neither.
        user_notifications.stage_new_device_alert(
            db, user_id=user.id, org_id=user.org_id, email=user.email,
            session_id=session_id)


#: S5 (cutover-security) · the login's second limit, by the account it names, beside the decorator's 10/minute by
#: address: one address cannot spread guesses over many accounts, and many addresses cannot hammer one account unseen.
#: Rework 1 SR1 · three times what one address can send, so one address can never lock an account out: the right
#: password from anywhere else still signs in. Spending it takes three addresses or more inside the minute, and only
#: then is the account's next sign-in held, for the rest of that minute.
#: #485 · EVERY attempt is counted, before bcrypt. Counted only after a failure, the tries already past the check
#: when the thirtieth failed all went on to bcrypt, so failures in flight passed the limit. A right password counts too
#: (MAIN, 2026-10-23): thirty sign-ins to one account in a minute is no person's.
LOGIN_ATTEMPTS_PER_ACCOUNT = "30/minute"


@router.post("/v1/auth/login")
@limiter.limit("10/minute")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    email = payload.email.strip().lower()
    # Keyed by a digest, so the limiter's memory holds no address in the clear. Counted here, before any password is
    # checked (#485), and refused once the account's minute is spent.
    account = hashlib.sha256(email.encode("utf-8")).hexdigest()
    spend_or_refuse("login-account-attempts", account, LOGIN_ATTEMPTS_PER_ACCOUNT)
    pw = payload.password.encode("utf-8")
    # Emails are unique only *within* an org (uq_user_org_email), so the same
    # address can exist in several tenants. Authenticate against every candidate
    # and let the PASSWORD select the org — never index-scan order, which would
    # let one tenant's login silently resolve to another tenant's account.
    candidates = db.execute(select(User).where(User.email == email)).scalars().all()
    disabled_match = False
    blocked_org: str | None = None
    refused_here: list[tuple] = []        # L27 rework 2 · (workspace, member) the allow-list refused, written below
    for user in candidates:
        if bcrypt.checkpw(pw, user.password_hash.encode("utf-8")):
            if user.disabled:
                disabled_match = True
                continue                      # keep looking for an active account
            # A dead or suspended workspace must NOT shadow a healthy account on the
            # same address: remember why it was refused and keep scanning, exactly as
            # the `disabled` branch above does. Raising here locked a user out of a
            # good account because an unrelated stale org happened to match first.
            # #592 · `auth.workspace_hold`, the rule every door reads: a row the purge
            # removed between the two reads is refused too, not signed in. L27 · #614 · and the
            # workspace's IP allow-list (`auth.sign_in_refusal`): a refused address is told so after
            # the password, sent no code, and another workspace on this address may still allow it.
            why = sign_in_refusal(request, db.get(Organization, user.org_id))
            if why == IP_REFUSED_DETAIL:
                refused_here.append((user.org_id, user.id))
            if why:
                blocked_org = blocked_org or why
                continue
            # Opt-in email-OTP MFA: email a code and stop — no session until it's
            # verified at /v1/auth/mfa. (Phase 5 · 5B.5)
            if user.mfa_enabled:
                # #467 · the code comes with a challenge only this response carries; the code step needs both.
                challenge = mfa.issue_code(db, user, user.email)
                return {"mfa_required": True, "email": user.email, "challenge": challenge}
            sid = _establish_session(request, user, db, payload.remember_me, proved=True)
            _record_login_and_alert(request, user, db, email, sid)
            return {"email": user.email, "role": user.role}
    if not candidates:
        bcrypt.checkpw(pw, _DUMMY_HASH)       # equalize timing vs. the valid-email path
    # L27 rework 2 · D1 (b): nothing signed the person in (no session, no code step), so each workspace whose
    # allow-list refused the password gets its failed row. Written in the loop, a refusing workspace read before the
    # one the person signed into gained a row by the database's order.
    for org_id, user_id in refused_here:
        _record_refused_address(db, request, email, org_id, user_id)
    if blocked_org:
        raise HTTPException(status_code=403, detail=blocked_org)
    if disabled_match:
        raise HTTPException(status_code=403, detail="Account disabled")
    # Attribute the failure to the org when the address resolves to exactly ONE
    # account. Failures were always recorded with org_id NULL, so the admin
    # login-history view — scoped to the org — never showed a single failed
    # attempt, which is the half of login history worth reading. Left unattributed
    # when the address exists in several tenants: guessing which one someone was
    # trying to reach would leak the existence of the other.
    attributed = candidates[0] if len(candidates) == 1 else None
    login_history.record(db, request, email, False, attributed)
    raise HTTPException(status_code=401, detail="Invalid email or password")


#: #502 · a Google link waiting for its MFA code, in the signed session: the user, the Google sub, and the hash of
#: the challenge the Google step returned. `mfa_verify` writes the link only for that challenge.
PENDING_GOOGLE_LINK = "google_link"

#: #501 · a sign-in's emailed code step waiting in the signed session (`stage_code_step`), read by the sign-in page
#: from `/v1/auth/sso/pending`; never in a URL. Its value is the key the SSO callback has always used, so a code step
#: in flight at a deploy keeps working.
PENDING_CODE_STEP = "sso_mfa"
#: L27 · #614 · a refused company sign-in waiting for the sign-in page to say it (`sso.sso_callback`); it ends when a
#: new company sign-in starts, at a code step, and with the session a sign-in makes (`_establish_session` clears all)
PENDING_SSO_REFUSAL = "sso_refused"


def stage_code_step(request: Request, email: str, challenge: str) -> None:
    """#501 · a sign-in's emailed code step, left in this browser's signed session for the sign-in page. The SSO
    callback leaves it, and L27 (#614, MAIN's D5) the Google step too, so a Google sign-in begun on the sale site's
    homepage, which has no code step, finishes on the sign-in.

    L33 · #618 · the session keeps the challenge's HASH, never the challenge: the signed cookie is readable, and the
    code step's check compares hashes (`mfa.challenged`), so the hash is all it needs. The sign-in sends its code with
    no challenge and `mfa_verify` takes this hash (`pending_code_step_hash`). The Google link waiting beside it
    (`PENDING_GOOGLE_LINK`) kept only the hash already; with the raw challenge beside it, that hid nothing."""
    request.session.pop(PENDING_SSO_REFUSAL, None)
    request.session[PENDING_CODE_STEP] = {"email": email, "challenge_hash": mfa.hash_code(challenge),
                                          "at": datetime.now(timezone.utc).isoformat()}


def pending_code_step(request: Request) -> dict | None:
    """L33 · #618 · the code step this session holds, while it is younger than its code (`mfa.TTL`), or None."""
    pending = request.session.get(PENDING_CODE_STEP)
    try:
        fresh = datetime.now(timezone.utc) - datetime.fromisoformat(pending["at"]) <= mfa.TTL
    except (TypeError, KeyError, ValueError):
        return None
    return pending if fresh and isinstance(pending.get("email"), str) else None


def pending_code_step_hash(request: Request, email: str) -> str | None:
    """L33 · #618 · the hashed challenge of this session's code step for `email`, or None. A step staged before L33
    held the challenge itself; it is hashed here, so a code step in flight at the deploy still finishes."""
    pending = pending_code_step(request)
    if pending is None or pending["email"] != email:
        return None
    if isinstance(pending.get("challenge_hash"), str):
        return pending["challenge_hash"]
    return mfa.hash_code(pending["challenge"]) if isinstance(pending.get("challenge"), str) else None


def _record_refused_address(db: Session, request: Request, email: str, org_id, user_id, *,
                            handoff_user: User | None = None) -> None:
    """L27 rework 1 · D1 (b) (MAIN, on the review): a sign-in the workspace's IP allow-list refused after the credential
    passed leaves one failed sign-in row for the member, from that address, the row a wrong password writes, so a
    password used from a blocked address leaves its trace (before L27 it was recorded as a success). The one writer
    for the password loop and the doors. A company sign-in for someone not yet a member names the workspace alone
    (`user_id` None). Rework 2 · a desktop handoff's row is folded as an old app's refusal is
    (`handoff_refusals.record_refused_address`: one per address a day), under the same per-workspace bound."""
    if handoff_user is not None:
        if spend("handoff-refused", f"org:{org_id}", HANDOFF_REFUSED_PER_ORG):
            handoff_refusals.record_refused_address(db, request, handoff_user, datetime.now(timezone.utc))
        return
    login_history.record(db, request, email, False, org_id=org_id, user_id=user_id)


def _refuse_closed_sign_in(request: Request, db: Session, org: Organization | None, email: str,
                           user: User | None, *, handoff: bool = False) -> None:
    """L27 · `auth.sign_in_refusal` as a 403, at a door whose credential has passed; with the allow-list's refusal,
    its failed row (`_record_refused_address`). A held workspace writes none, as before.

    Rework 2 · the door's own transaction is rolled back first: `login_history.record` commits, and that commit saved
    whatever the door had pending (the code step's right code spent, its lock dropped). The 403 is raised with the
    `why` already read, and the row takes the ids kept before the rollback, so nothing expired is read again."""
    why = sign_in_refusal(request, org)
    if why is None:
        return
    org_id = org.id if org is not None else None
    user_id = user.id if user is not None else None
    db.rollback()
    if why == IP_REFUSED_DETAIL:
        _record_refused_address(db, request, email, org_id, user_id, handoff_user=user if handoff else None)
    raise HTTPException(status_code=403, detail=why)


class MfaRequest(BaseModel):
    email: str
    code: str
    # #467 · the challenge the password step returned with the code: the proof that step happened. Optional here
    # only so an older client gets the 401 that tells it what to do, rather than a 422.
    challenge: str | None = None
    remember_me: bool = False     # P3: carry the remember-me choice through the MFA step


@router.post("/v1/auth/mfa")
@limiter.limit("10/minute")
def mfa_verify(payload: MfaRequest, request: Request, db: Session = Depends(get_db)):
    """Step 2 of dashboard MFA: the challenge finds the account, the code proves the mailbox, then the session.

    #467 · THE CODE STEP PROVES THE PASSWORD STEP. The account is the one whose challenge this is
    (`mfa.challenged`, constant time): the challenge selects the tenant the password did, among same-email
    accounts, and a code is never tried on every one. With no challenge, or a wrong one, the answer is 401 and no
    code is weighed, so nobody who skipped the password step can use, guess or burn a code (#468 item 7).

    #448 · then the code goes through `mfa.check_code`, under the lock `mfa.challenged` took when it matched:
    counted, and burned at the fifth wrong code, which answers 429 until the person signs in again. The right code
    spends the challenge with it."""
    email = payload.email.strip().lower()
    candidates = db.execute(select(User).where(User.email == email)).scalars().all()
    # L33 · #618 · a sign-in's code step (SSO, Google) sends no challenge: its hash waits in this session
    kept = None if payload.challenge else pending_code_step_hash(request, email)
    user = mfa.challenged(db, candidates, payload.challenge, challenge_hash=kept)
    if user is None or not user.mfa_enabled or user.disabled:
        raise HTTPException(status_code=401, detail=(mfa.CHALLENGE_WRONG_DETAIL if payload.challenge or kept
                                                     else mfa.CHALLENGE_MISSING_DETAIL))
    verdict = mfa.check_code(db, user, payload.code, hash_attr="mfa_code_hash",
                             expires_attr="mfa_code_expires_at", failed_attr="mfa_failed_codes")
    if verdict == mfa.BURNED:
        raise HTTPException(status_code=429, detail=mfa.BURNED_DETAIL)
    if verdict != mfa.OK:
        raise HTTPException(status_code=401, detail="Invalid or expired code")
    # #469 item 5 · a workspace deleted between the two steps is refused here as the password step refuses it,
    # beside the suspended one: `deleted_at` set (the soft delete), or the row gone (the purge). #592 · by
    # `auth.workspace_hold`, the rule every door reads. L27 · #614 · and the IP allow-list (`auth.sign_in_refusal`).
    _refuse_closed_sign_in(request, db, db.get(Organization, user.org_id), user.email, user)
    # #502 · the Google link that waited for this code, only when this is the challenge the Google step returned,
    # the account is still unlinked, and no other account took the sub meanwhile (it is unique).
    link = request.session.get(PENDING_GOOGLE_LINK)
    if (isinstance(link, dict) and link.get("user_id") == str(user.id) and user.google_sub is None
            and mfa.challenge_matches(link.get("challenge"), payload.challenge, challenge_hash=kept)
            and db.execute(select(User.id).where(User.google_sub == link.get("sub"))).first() is None):
        user.google_sub = link["sub"]
    user.mfa_challenge_hash = None          # single use: spent with the code
    db.commit()
    sid = _establish_session(request, user, db, payload.remember_me, proved=True)
    _record_login_and_alert(request, user, db, user.email, sid)
    return {"email": user.email, "role": user.role}


class ForgotPasswordRequest(BaseModel):
    email: str


class ResetPasswordRequest(BaseModel):
    token: str
    new_password: str


@router.post("/v1/auth/forgot-password")
@limiter.limit("5/minute")
def forgot_password(payload: ForgotPasswordRequest, request: Request,
                    db: Session = Depends(get_db)):
    """Email a reset link to every ACTIVE account with this address. Always 200
    and silent — never reveals whether the email exists (enumeration-safe)."""
    email_addr = payload.email.strip().lower()
    users = db.execute(select(User).where(User.email == email_addr)).scalars().all()
    base = password_reset.sign_in_url()   # L25 · the sign-in's own page
    for user in users:
        if not user.disabled:
            password_reset.issue_reset(db, user, user.email, base)
    return {"status": "ok"}


@router.post("/v1/auth/reset-password")
@limiter.limit("5/minute")
def reset_password(payload: ResetPasswordRequest, request: Request,
                   db: Session = Depends(get_db)):
    """Consume a single-use reset token and set the new password."""
    if len(payload.new_password) < 8:
        raise HTTPException(status_code=422,
                            detail="new password must be at least 8 characters")
    token_hash = password_reset.hash_token(payload.token)
    users = db.execute(
        select(User).where(User.reset_token_hash == token_hash)).scalars().all()
    for user in users:
        if not user.disabled and password_reset.token_valid(user, payload.token):
            # The reuse guard change-password has had since P1, by the other
            # door (#35): same wording, same status. Only AFTER the token is
            # accepted, so an invalid link never learns whether a guess matches
            # the stored hash - and BEFORE the token is consumed, so the user
            # can try again with a different password on the same link.
            if bcrypt.checkpw(payload.new_password.encode("utf-8"),
                              user.password_hash.encode("utf-8")):
                raise HTTPException(
                    status_code=400,
                    detail="new password must be different from your previous one")
            user.password_hash = _bcrypt(payload.new_password)
            password_reset.clear_reset(user)
            # #503 · a reset is the answer to a compromise: every session of the account ends with the old password.
            _scope_org(db, user.org_id)
            end_user_sessions(db, user.id)
            db.commit()
            return {"status": "password_reset"}
    raise HTTPException(status_code=401, detail="Invalid or expired reset link")


@router.post("/v1/auth/logout")
def logout(request: Request, db: Session = Depends(get_db)):
    # P3: revoke this device's DB session row so the opaque token can't be reused, then drop the cookie.
    token = request.session.get("session_token")
    org_id = request.session.get("org_id")
    if token and org_id:
        try:
            _scope_org(db, uuid.UUID(str(org_id)))
            db.query(UserSession).filter(
                UserSession.token_hash == hash_session_token(token),
                UserSession.revoked_at.is_(None),
            ).update({UserSession.revoked_at: datetime.now(timezone.utc)},
                     synchronize_session=False)
            db.commit()
        except Exception:
            db.rollback()
    request.session.clear()
    return {"status": "logged_out"}


# ─────────────────────────── device sessions (P3) ───────────────────────
@router.get("/v1/auth/sessions")
def list_sessions(request: Request, user: User = Depends(require_user),
                  db: Session = Depends(get_db)):
    """Your active device sessions (this-device flagged). token_hash is NEVER serialized."""
    cur = request.session.get("session_token")
    cur_hash = hash_session_token(cur) if cur else None
    now = datetime.now(timezone.utc)
    rows = db.execute(
        select(UserSession).where(
            UserSession.user_id == user.id, UserSession.revoked_at.is_(None)
        ).order_by(UserSession.created_at.desc())
    ).scalars().all()
    items = []
    for s in rows:
        if s.expires_at is not None and now >= s.expires_at:
            continue                             # expired (kept in table, just not shown as active)
        items.append({
            "id": str(s.id), "ip": s.ip, "user_agent": s.user_agent,
            "created_at": s.created_at.isoformat() if s.created_at else None,
            "last_seen_at": s.last_seen_at.isoformat() if s.last_seen_at else None,
            "expires_at": s.expires_at.isoformat() if s.expires_at else None,
            "current": cur_hash is not None and s.token_hash == cur_hash,
        })
    return {"items": items}


@router.post("/v1/auth/sessions/{session_id}/revoke")
def revoke_session(session_id: str, request: Request,
                   user: User = Depends(require_user), db: Session = Depends(get_db)):
    """Revoke one of your device sessions (active-devices list). Audited via account_actions."""
    try:
        sid = uuid.UUID(session_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="not found")
    s = db.get(UserSession, sid)          # RLS-scoped by require_user → cross-org rows are invisible
    if s is None or s.user_id != user.id:
        raise HTTPException(status_code=404, detail="not found")
    if s.revoked_at is None:
        s.revoked_at = datetime.now(timezone.utc)
        account_audit.record_account_action(
            db, org_id=user.org_id, actor_email=user.email,
            action="auth.session_revoke", target=str(s.id))
        db.commit()
    return {"status": "revoked", "id": str(s.id)}


@router.post("/v1/auth/logout-all")
def logout_all(request: Request, user: User = Depends(require_user),
               db: Session = Depends(get_db)):
    """Revoke ALL your device sessions (including this one) — log out everywhere. Audited."""
    n = end_user_sessions(db, user.id)      # one revoke path (rework 1)
    account_audit.record_account_action(
        db, org_id=user.org_id, actor_email=user.email,
        action="auth.logout_all", target=str(user.id), detail={"revoked": int(n)})
    db.commit()
    request.session.clear()
    return {"status": "logged_out_everywhere", "revoked": int(n)}


# ─────────────────────────── step-up (re-auth) for danger actions (P15) ───────
# The code lives `mfa.TTL`, five minutes, like every emailed code (`mfa.issue_row_code`).


@router.post("/v1/auth/step-up/request")
@limiter.limit("6/minute")
def step_up_request(request: Request, user: User = Depends(require_user),
                    db: Session = Depends(get_db)):
    """Email a fresh 6-digit step-up code (stored hashed in verification_codes — NEVER on the login-MFA
    columns, so step-up can't collide with email-OTP login). Invalidates prior unconsumed codes."""
    _scope_org(db, user.org_id)
    # #458 · the row of its own this code always had; issuing it spends the older ones.
    code = mfa.issue_row_code(db, VerificationCode, "step_up", user_id=user.id, org_id=user.org_id)
    html, plain = et.layout(
        title="Confirm it's you",
        preheader=f"Your Foxy Audit security code is {code}",
        blocks=[
            et.paragraph("Use this one-time code to confirm a sensitive change to your account."),
            et.code_block(code),
            et.muted("It expires in 5 minutes. If you didn't request this, ignore this email and "
                     "change your password."),
        ],
    )
    email_mod.send_email(to=user.email, subject="Your Foxy Audit security code", html=html, text=plain)
    return {"status": "code_sent", "email": user.email}


class StepUpConfirmRequest(BaseModel):
    code: str


@router.post("/v1/auth/step-up/confirm")
@limiter.limit("10/minute")
def step_up_confirm(payload: StepUpConfirmRequest, request: Request,
                    user: User = Depends(require_user), db: Session = Depends(get_db)):
    """Verify the emailed code and mint a ~10-min step-up grant for danger actions (a burst then needs
    a single code, not one per click). Wrong/expired code → 400. Audited via account_actions.

    #458 · through `mfa.check_code`: the row is locked, compared in constant time (it was `!=`), and the
    fifth wrong code burns it: 429 until the next `/request`."""
    _scope_org(db, user.org_id)
    row = mfa.latest_code_row(db, VerificationCode, "step_up", user_id=user.id)
    verdict = mfa.WRONG if row is None else mfa.check_code(
        db, row, payload.code, hash_attr="code_hash", expires_attr="expires_at",
        failed_attr="failed_codes", consumed_attr="consumed_at")
    if verdict == mfa.BURNED:
        raise HTTPException(status_code=429, detail=mfa.BURNED_DETAIL)
    if verdict != mfa.OK:
        raise HTTPException(status_code=400, detail="invalid or expired code")
    grant_step_up(request)
    account_audit.record_account_action(
        db, org_id=user.org_id, actor_email=user.email, action="account.step_up")
    db.commit()
    return {"status": "step_up_granted"}


# ── Desktop pet → dashboard auto-login handoff (single-use, short-TTL token) ──
HANDOFF_TTL = timedelta(seconds=120)
#: #421 · R3 · how long a proved sign-in keeps an MFA-off admin's handoff free of the emailed code.
HANDOFF_REVERIFY_AFTER = timedelta(days=7)
#: #421 · wrong codes one handoff token takes before it is burned.
HANDOFF_MAX_CODES = 5
#: #421 · a code is emailed at most this often per admin, however many handoff tokens ask for one. Read from the
#: admin's own tokens (`_last_handoff_code`), never from their login code.
HANDOFF_RESEND_AFTER = timedelta(minutes=1)
#: #421 · a handoff code lives as long as a login code, and its token as long as its code.
HANDOFF_CODE_TTL = mfa.TTL
#: #421 · the 429 for the fifth wrong code, and for a fresh token's first step in the rest of that minute.
HANDOFF_BURNED_DETAIL = "Too many wrong codes. Try again in a minute."
#: #421 rework · the 429 for a fresh token's first step within a minute of another token's live code. Codes are
#: not shared between tokens, so it gets none, and waits.
HANDOFF_PENDING_DETAIL = "A code went out for another sign-in less than a minute ago. Try again in a minute."
#: D5, rework 1 A-R8 (owner, 2026-10-06) · the 401 for a first step that needs the code from an app that cannot take
#: it. Not the MFA path's sentence: a 1.11.0 desktop shows a key sign-in's error whole only when it holds "workspace"
#: (or "suspended", "deleted"), and otherwise adds "check the key and the backend URL in Settings" and marks the key
#: bad. It ends "sign in again." (`mfa.SIGN_IN_AGAIN`), which the 1.18.0 desktop and the dashboard read as the
#: sign-in being over.
HANDOFF_OLD_APP_DETAIL = ("This workspace needs the latest version of the Foxy Audit desktop app to sign in. "
                          "Update the app, then sign in again.")
#: S1 (cutover-security) · handoff tokens one workspace may mint a minute, counted by the workspace whichever of its
#: keys asks (`logs.org_rate_limit_key`). The desktop mints one per "open the dashboard".
#: Rework 1 SR7 · 60, one a second: a team opening its dashboards in the same minute (a stand-up of twenty, each
#: clicking twice) is never held, while a stolen key looping on the mint still runs into it. A mint is one token row,
#: purged a day after it expires (#449), so 60 a minute costs nothing worth bounding further.
HANDOFF_MINT_RATE = "60/minute"
#: S1 · refused old-app redeems a minute per workspace that are COUNTED, beside the redeem's own limit per address:
#: a token is left unspent by the refusal, so one token from many addresses would otherwise reach the count once per
#: address. Rework 1 SR7 · past it, the try is still refused with `HANDOFF_OLD_APP_DETAIL`, the sentence an old app
#: shows whole; it is only not counted again. What it bounds is the writes, not the answer.
HANDOFF_REFUSED_PER_ORG = "10/minute"


class HandoffRedeemRequest(BaseModel):
    token: str
    # #421 · the emailed 6-digit code, on the second call, after the first answered `code_required`.
    code: str | None = None
    # D5 · the client can take the code step: the 1.18.0 desktop and the dashboard send it on the first call. An
    # older app cannot, so when a code is needed it is told to update, and nothing is minted or sent.
    accepts_code: bool = False


def _masked(address: str) -> str:
    """`a•••@example.test`: which mailbox the code went to, without handing the address to whoever holds the key
    (S3: the key reaches the full address only through a completed sign-in)."""
    local, _, domain = address.partition("@")
    return f"{local[:1]}•••@{domain}" if domain else "•••"


def _handoff_needs_code(user: User, now: datetime) -> bool:
    """#421 · R1 · always under MFA; with MFA off, when the last PROVED sign-in is older than
    `HANDOFF_REVERIFY_AFTER`, or there has never been one."""
    if user.mfa_enabled:
        return True
    last = user.last_verified_login_at
    return last is None or now - last > HANDOFF_REVERIFY_AFTER


def _email_handoff_code(to_email: str, code: str) -> None:
    """#421 rework · R2 · the handoff's OWN email. The login code's advice, "if you didn't try to sign in, ignore
    this email", is wrong for it: a handoff code nobody asked for means someone is using the workspace's SDK key.
    So this one says where the request came from, and what to do if the admin did not make it."""
    html, plain = et.layout(
        title="Your desktop app sign-in code",
        preheader=f"Your Foxy Audit desktop app sign-in code is {code}",
        blocks=[
            et.paragraph("Use this one-time code to finish signing in from the Foxy Audit desktop app. The request "
                         "used your workspace's SDK key."),
            et.code_block(code),
            et.muted("It expires in 5 minutes."),
            et.callout("Didn't ask for this? Then someone else is using your workspace's SDK key to sign in as you. "
                       "Regenerate the key now: sign in to the dashboard, open Access, and choose Regenerate API key. "
                       "That revokes every key in the workspace and issues one new key in their place.",
                       tone="warn"),
        ],
    )
    email_mod.send_email(to=to_email, subject="Your Foxy Audit desktop app sign-in code, requested with your SDK key",
                         html=html, text=plain)


def _issue_handoff_code(db: Session, row: AuthHandoffToken, user: User, now: datetime) -> None:
    """#421 rework · a code of the TOKEN's own: its hash and expiry on the token row, a fresh count of wrong
    guesses, and the token kept alive as long as the code. The admin's login code (`mfa_code_*`) is never read or
    written here, so a key-holder can neither burn it nor use it, and `/v1/auth/mfa` never sees this one."""
    code = mfa.new_otp()
    row.code_hash = mfa.hash_code(code)
    row.code_expires_at = now + HANDOFF_CODE_TTL
    row.failed_codes = 0
    if row.code_expires_at > row.expires_at:
        row.expires_at = row.code_expires_at
    db.commit()
    _email_handoff_code(user.email, code)


def _last_handoff_code(db: Session, user: User) -> AuthHandoffToken | None:
    """#421 rework · the admin's most recent handoff code, read from their own tokens: the once-a-minute record.
    A used code is cleared whole and holds no minute; a burned one keeps its expiry, and does."""
    return db.execute(
        select(AuthHandoffToken)
        .where(AuthHandoffToken.user_id == user.id, AuthHandoffToken.code_expires_at.is_not(None))
        .order_by(AuthHandoffToken.code_expires_at.desc()).limit(1)
    ).scalar_one_or_none()


@router.post("/v1/auth/handoff")
@limiter.limit(HANDOFF_MINT_RATE, key_func=org_rate_limit_key)
def create_handoff(request: Request, org: Organization = Depends(require_org), db: Session = Depends(get_db)):
    """Mint a single-use ~2-minute token for this org's admin. The desktop pet (which
    holds the org API key) calls this, then opens the dashboard with ?handoff=<token> so
    the person lands already logged in — no bare unauthenticated link, no retyped password.

    🔴 #418 · THE ORG API KEY, NEVER A COOKIE (`require_org`, not `resolve_org`). A
    cookie here let a MEMBER mint a token that `redeem` turned into a session as the
    org's first ADMIN, and let a cookie revoked by `logout-all` mint a fresh one (MAIN,
    6484b25). The desktop's two mints both force the Bearer key; the hermetic guard in
    tests/test_auth_guards.py keeps them that way. "The key becomes the first admin" is
    itself a design question, #421, for the owner — unchanged here.

    S1 (cutover-security) · limited per workspace (`HANDOFF_MINT_RATE`), counted by the org the key proved, never
    by the header as sent."""
    admin = db.execute(
        select(User).where(User.org_id == org.id, User.role == "admin",
                           User.disabled.is_(False)).order_by(User.email)
    ).scalars().first()
    if admin is None:
        raise HTTPException(status_code=404, detail="no active admin user for this workspace")
    raw = secrets.token_urlsafe(32)
    db.add(AuthHandoffToken(
        token_hash=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        user_id=admin.id, org_id=org.id,
        expires_at=datetime.now(timezone.utc) + HANDOFF_TTL,
    ))
    db.commit()
    return {"token": raw, "expires_in": int(HANDOFF_TTL.total_seconds())}


#: #485 · the redeem's limit, by client address. 120, not 30: an office behind one address redeems many desktops'
#: tokens at the start of a day, and 30 answered it with a bare 429. A token is 256 random bits (`token_urlsafe(32)`)
#: alive for `HANDOFF_TTL`, so no rate here helps a guesser; refused redeems are bounded per workspace as well
#: (`HANDOFF_REFUSED_PER_ORG`).
HANDOFF_REDEEM_RATE = "120/minute"


@router.post("/v1/auth/handoff/redeem")
@limiter.limit(HANDOFF_REDEEM_RATE)
def redeem_handoff(payload: HandoffRedeemRequest, request: Request,
                   db: Session = Depends(get_db)):
    """Redeem a handoff token (unauthenticated — the token IS the credential): require it
    to be single-use + unexpired, mark it used, and establish the dashboard session.

    🔴 #421 · THE SDK KEY ALONE NO LONGER MAKES AN ADMIN SESSION. The owner's rule (2026-09-29): the emailed
    6-digit code is asked for every time when the admin has MFA on, and with MFA off when the admin's last proved
    sign-in is more than seven days old, or never happened (`_handoff_needs_code`). Who the token signs in as, and
    that it is single-use and minted only by the SDK key, are unchanged (R4).

    * No code, none needed: today's one step. It proves nothing, so it stamps nothing (R2).
    * No code, one needed: email the TOKEN its own code (rework 1: never the admin's login code, which a key-holder
      could otherwise burn or use), keep the token alive for the code's five minutes, and answer `code_required`
      with the address masked. No session. At most one code a minute per admin, read from their tokens: inside
      that minute a fresh token gets none, and a 429 (`HANDOFF_BURNED_DETAIL` after a burn, else
      `HANDOFF_PENDING_DETAIL`); the same token asking again keeps its code, and after the minute gets a new one.
    * A code: this token's own. Right: the code cleared, the token spent, the session made and the sign-in
      stamped. Wrong: counted; the fifth burns the token and its code (a 429), and nothing else.
    * Rework 2 A2-R1 · "no code" is a request with no `code` key. An empty or blank code is the code step's (the
      dashboard sends its trimmed field as it is): 401 "Invalid or expired code", like a code it cannot use, with
      nothing weighed, so no guess counted, no history row and nothing sent; the token and its code live on.

    D5 · the code step is only for a client that says it can take one (`accepts_code`). An app older than 1.18.0
    read `code_required` as a sign-in and carried on with no session, while the email it caused told the admin to
    regenerate the SDK key. Without the marker, a first step that needs a code answers 401
    (`HANDOFF_OLD_APP_DETAIL`) before anything is minted, stored or sent; the token is left as it was, as the
    refusals before it leave theirs (a used or expired token, a disabled admin, a deleted workspace).

    S1 (cutover-security; D5 as the owner amended it, 2026-10-07) · the refusal keeps the tripwire the code's email
    was, at most once a day: `handoff_refusals.record` counts it, writes one failed sign-in row per address a day in
    the workspace (the first try's row names the admin its token names; that address's later tries that day add to
    its `attempts` whichever admin their token names, SR11; #485), and keeps the dashboard notice's count. The try that opens a day stages an email for every admin of the workspace in the
    notifications outbox, which the worker sends and retries (rework 1 SR4); the request sends nothing. Counted
    refusals are limited per workspace (`HANDOFF_REFUSED_PER_ORG`) as well as per address; past that, the old app
    still gets its sentence (SR7)."""
    token_hash = hashlib.sha256(payload.token.encode("utf-8")).hexdigest()
    # Rework 2 · THE TOKEN ROW IS LOCKED FOR THE WHOLE REDEEM, so concurrent redeems of one token take turns: no
    # wrong guess drops out of the count of five, and no token is spent twice. Every write below commits before
    # the lock goes, and a session is only made after its spend is committed. Token first, then (in the first
    # step) the admin's user row: every redeem takes them in that order, so two cannot deadlock.
    row = db.execute(
        select(AuthHandoffToken).where(AuthHandoffToken.token_hash == token_hash).with_for_update()
    ).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if row is None or row.used_at is not None or row.expires_at < now:
        raise HTTPException(status_code=401, detail="Invalid or expired handoff")
    user = db.get(User, row.user_id)
    if user is None or user.disabled:
        raise HTTPException(status_code=401, detail="Invalid or expired handoff")
    org = db.get(Organization, user.org_id)
    # #592 · `auth.workspace_hold`, the rule every door reads: a suspended workspace too, which this door alone let
    # through to a session that every later request refused.
    # L27 · #614 · and the IP allow-list (`auth.sign_in_refusal`): a refused address leaves the token as it was and
    # is sent no code, as the refusals above leave theirs.
    _refuse_closed_sign_in(request, db, org, user.email, user, handoff=True)
    if payload.code is None:
        if not _handoff_needs_code(user, now):
            row.used_at = now
            db.commit()
            sid = _establish_session(request, user, db, proved=False)
            _record_login_and_alert(request, user, db, user.email, sid)
            return {"email": user.email, "role": user.role}
        if not payload.accepts_code:
            if spend("handoff-refused", f"org:{org.id}", HANDOFF_REFUSED_PER_ORG):
                handoff_refusals.record(db, request, user, now)
            raise HTTPException(status_code=401, detail=HANDOFF_OLD_APP_DETAIL)
        # One admin, one code a minute: their row is locked (after the token's), so two first steps at once
        # cannot both send one.
        db.execute(select(User.id).where(User.id == user.id).with_for_update())
        last = _last_handoff_code(db, user)
        recent = last is not None and now - (last.code_expires_at - HANDOFF_CODE_TTL) < HANDOFF_RESEND_AFTER
        if row.code_hash is not None:
            # This token asked before, and its code is live (a token lives as long as its code). Inside the minute
            # it keeps that code; after it, a fresh code and a fresh five guesses, the old code gone in the swap.
            if not recent:
                _issue_handoff_code(db, row, user, now)
            return {"code_required": True, "email": _masked(user.email)}
        if recent:
            # Another token's code went out under a minute ago, and codes are not shared: this one gets none. After
            # a burn (the hash cleared, its expiry kept) that is the burn's 429; otherwise a live code is out.
            raise HTTPException(status_code=429, detail=HANDOFF_BURNED_DETAIL if last.code_hash is None
                                else HANDOFF_PENDING_DETAIL)
        _issue_handoff_code(db, row, user, now)
        return {"code_required": True, "email": _masked(user.email)}
    code = payload.code.strip()
    if not code:
        raise HTTPException(status_code=401, detail="Invalid or expired code")
    if not mfa.code_matches(row.code_hash, row.code_expires_at, code):
        row.failed_codes = (row.failed_codes or 0) + 1
        if row.failed_codes >= HANDOFF_MAX_CODES:
            # The burn ends this token and its code, and nothing else: the admin's login code is out of reach. The
            # expiry stays as the once-a-minute record, so the next token is not handed a fresh code to guess at.
            # The 429 says the token is gone, so a client leaves the code step instead of sending a sixth.
            row.used_at = now
            row.code_hash = None
            db.commit()
            raise HTTPException(status_code=429, detail=HANDOFF_BURNED_DETAIL)
        db.commit()
        raise HTTPException(status_code=401, detail="Invalid or expired code")
    row.code_hash = None
    row.code_expires_at = None          # a used code holds no minute
    row.used_at = now
    db.commit()
    sid = _establish_session(request, user, db, proved=True)
    _record_login_and_alert(request, user, db, user.email, sid)
    return {"email": user.email, "role": user.role}


@router.get("/v1/auth/handoff-refusals")
def handoff_refusals_notice(admin: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    """S1 (cutover-security) · the dashboard notice for a workspace's admins: how many old-app org-key sign-ins
    were refused since an admin last dismissed it, and when the latest came. `count` 0 means nothing to show."""
    return handoff_refusals.notice(db, admin.org_id)


@router.post("/v1/auth/handoff-refusals/dismiss")
def dismiss_handoff_refusals(admin: User = Depends(require_role("admin")), db: Session = Depends(get_db)):
    """S1 · an admin dismisses the notice; the next refused try starts its count again. Audited."""
    shown = handoff_refusals.dismiss(db, admin.org_id, datetime.now(timezone.utc))
    account_audit.record_account_action(
        db, org_id=admin.org_id, actor_email=admin.email, action="security.handoff_notice_dismiss",
        detail={"count": shown})
    db.commit()
    return {"status": "dismissed", "count": 0}


@router.get("/v1/auth/me", response_model=MeResponse)
def me(user: User = Depends(require_user)):
    return MeResponse(email=user.email, role=user.role,
                      mfa_enabled=bool(user.mfa_enabled),
                      full_name=user.full_name, preferences=user.preferences or {},
                      has_avatar=bool(user.avatar_path),
                      avatar_updated_at=(user.avatar_updated_at.isoformat()
                                         if user.avatar_updated_at else None),
                      google_linked=user.google_sub is not None,
                      profile_editor=may_edit_profile(user))



class LoginHistoryItem(BaseModel):
    email: str
    # #439 · `ip` and `user_agent` keep their names so the dashboard and the desktop
    # need no change, and carry the COARSE values: the /24-or-/48 class and the
    # browser + OS family. `ip_class` / `ua_family` say the same thing by name.
    ip: str | None = None
    user_agent: str | None = None
    ip_class: str | None = None
    ua_family: str | None = None
    success: bool
    created_at: str | None = None
    # S1 (cutover-security) · how many tries the row stands for: 1, except the rows an old desktop app's refused
    # org-key sign-ins fold into, one per address a day (`handoff_refusals`). Additive: a reader that ignores it
    # reads as before.
    attempts: int = 1
    # Rework 1 SR2 · that row's latest try: set on every refused old-app row (from its first try, rework 2 SR12),
    # null on the rows other paths write, whose `created_at` is their only one.
    last_at: str | None = None


def _history_item(r) -> "LoginHistoryItem":
    ip_cls, family = login_history.coarse_view(r)
    return LoginHistoryItem(
        email=r.email, ip=ip_cls, user_agent=family, ip_class=ip_cls, ua_family=family,
        success=r.success, created_at=r.created_at.isoformat() if r.created_at else None,
        attempts=r.attempts or 1,
        last_at=r.last_attempt_at.isoformat() if r.last_attempt_at else None)


@router.get("/v1/auth/login-history", response_model=list[LoginHistoryItem])
def login_history_view(admin: User = Depends(require_role("admin")),
                       db: Session = Depends(get_db)):
    """Recent login attempts for the admin's org (successes + attributed failures)."""
    rows = db.execute(
        select(LoginEvent).where(LoginEvent.org_id == admin.org_id)
        .order_by(login_history.latest().desc()).limit(50)
    ).scalars().all()
    return [_history_item(r) for r in rows]


@router.get("/v1/auth/login-history/me", response_model=list[LoginHistoryItem])
def my_login_history(user: User = Depends(require_user), db: Session = Depends(get_db)):
    """YOUR OWN recent sign-in attempts (P3 §7.3).

    The org-wide view above is admin-only, and rightly so — one member should not
    read another's IP addresses. But that left a member with no way to check their
    own account for a sign-in they do not recognise, which is the entire point of
    surfacing login history. Scoped to this user's own events only."""
    rows = db.execute(
        select(LoginEvent).where(LoginEvent.user_id == user.id)
        .order_by(login_history.latest().desc()).limit(50)
    ).scalars().all()
    return [_history_item(r) for r in rows]


@router.get("/v1/auth/users", response_model=list[UserListItem])
def list_users(
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """List the org's dashboard users — admin only (drives the settings page)."""
    users = db.execute(
        select(User).where(User.org_id == admin.org_id).order_by(User.email)
    ).scalars().all()
    return [UserListItem(id=str(u.id), email=u.email, role=u.role, disabled=u.disabled,
                         profile_editor=may_edit_profile(u))
            for u in users]


@router.post("/v1/auth/users", response_model=CreateUserResponse)
def create_user(
    payload: CreateUserRequest,
    request: Request,
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """Admin adds a dashboard user in their org. Without an explicit password the
    user is INVITED — created with an unusable random password and emailed a
    set-password link (5D.2). With a password, it's set directly (shown once)."""
    role = payload.role.strip().lower()
    if role not in _VALID_ROLES:
        raise HTTPException(status_code=422, detail=f"role must be one of {sorted(_VALID_ROLES)}")
    # 🔴 #445 · A NEW ADMIN IS A STEP-UP ACTION, as promoting one is (`change_role`, below): a session made from a
    # leaked SDK key must not be able to add a permanent admin of its choosing. Read from the normalised role, so
    # " ADMIN " is the admin role too. A member invite is unchanged. The 403 is the one the dashboard and the
    # desktop already turn into the emailed-code prompt.
    if role == "admin" and not step_up_active(request):
        raise HTTPException(status_code=403, detail="step_up_required")
    email = payload.email.strip().lower()
    if not email or "@" not in email:
        raise HTTPException(status_code=422, detail="a valid email is required")
    org = db.get(Organization, admin.org_id)
    seat_limit = get_settings().seat_limit_for(org.plan_tier if org else None)
    if seat_limit is not None:
        active_seats = db.execute(
            select(func.count()).select_from(User).where(
                User.org_id == admin.org_id, User.disabled.is_(False))
        ).scalar_one()
        if int(active_seats) >= seat_limit:
            raise HTTPException(
                status_code=402,
                detail={"code": "seat_limit_reached", "message": "Your plan has no available dashboard seats. Upgrade to invite another employee.",
                        "used": int(active_seats), "included": seat_limit},
            )
    invited = not payload.password
    # An invited account gets an unguessable, unusable password until the invitee
    # sets their own via the emailed link; a supplied password is used directly.
    temp = payload.password or secrets.token_urlsafe(32)

    user = User(org_id=admin.org_id, email=email, password_hash=_bcrypt(temp), role=role)
    db.add(user)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="a user with that email already exists")
    db.refresh(user)
    if invited:
        password_reset.issue_reset(db, user, user.email,
                                   password_reset.sign_in_url(), invite=True)
        return CreateUserResponse(id=str(user.id), email=user.email, role=user.role,
                                  invited=True,
                                  message="An invite email with a set-password link was sent.")
    return CreateUserResponse(id=str(user.id), email=user.email, role=user.role,
                              temp_password=temp)


@router.post("/v1/auth/change-password", dependencies=[Depends(require_step_up_user)])
def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    """Self-service password change (any logged-in user)."""
    if not bcrypt.checkpw(payload.current_password.encode("utf-8"),
                          user.password_hash.encode("utf-8")):
        raise HTTPException(status_code=403, detail="current password is incorrect")
    if len(payload.new_password) < 8:
        raise HTTPException(status_code=422, detail="new password must be at least 8 characters")
    # Only after the current-password check: a wrong current password must never
    # leak whether the new one happens to match the stored hash.
    #
    # Wording kept identical to the staff path, and deliberately free of the word
    # "current" — see the note in auth_staff.change_password.
    if bcrypt.checkpw(payload.new_password.encode("utf-8"),
                      user.password_hash.encode("utf-8")):
        raise HTTPException(status_code=400,
                            detail="new password must be different from your previous one")
    user.password_hash = _bcrypt(payload.new_password)
    # #503 · every other session of the account ends; this one, which proved the old password, keeps going.
    end_user_sessions(db, user.id, keep_token=request.session.get("session_token"))
    db.commit()
    return {"status": "password_changed"}


@router.post("/v1/auth/users/{user_id}/disable")
def disable_user(
    user_id: str,
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """Admin disables a user in their org. Cannot disable yourself (lockout guard)."""
    try:
        uid = uuid.UUID(str(user_id))
    except ValueError:
        raise HTTPException(status_code=422, detail="invalid user id")
    if uid == admin.id:
        raise HTTPException(status_code=400, detail="you cannot disable your own account")
    target = db.execute(
        select(User).where(User.id == uid, User.org_id == admin.org_id)
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=404, detail="user not found")
    target.disabled = True
    account_audit.record_account_action(
        db, org_id=admin.org_id, actor_email=admin.email, action="member.disable",
        target=target.email)
    db.commit()
    return {"status": "disabled", "id": str(target.id)}


# ─────────────────────── member management (P1 · §D) ────────────────────────

def _target_user(user_id: str, admin: User, db: Session) -> User:
    try:
        uid = uuid.UUID(str(user_id))
    except ValueError:
        raise HTTPException(status_code=422, detail="invalid user id")
    target = db.execute(
        select(User).where(User.id == uid, User.org_id == admin.org_id)
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(status_code=404, detail="user not found")
    return target


def _active_admin_count(org_id, db: Session, exclude=None) -> int:
    q = select(func.count()).select_from(User).where(
        User.org_id == org_id, User.role == "admin", User.disabled.is_(False))
    if exclude is not None:
        q = q.where(User.id != exclude)
    return db.execute(q).scalar_one()


class RoleChangeRequest(BaseModel):
    role: str


@router.post("/v1/auth/users/{user_id}/role", dependencies=[Depends(require_step_up_user)])
def change_role(
    user_id: str,
    payload: RoleChangeRequest,
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """Change a member's role (admin ↔ member). Refuses to demote the last active
    admin, so an org can never lock itself out of admin access."""
    role = payload.role.strip().lower()
    if role not in _VALID_ROLES:
        raise HTTPException(status_code=422, detail=f"role must be one of {sorted(_VALID_ROLES)}")
    target = _target_user(user_id, admin, db)
    if target.role == "admin" and role != "admin" and _active_admin_count(
            admin.org_id, db, exclude=target.id) == 0:
        raise HTTPException(status_code=400,
                            detail="this is the last admin: promote another member first")
    if target.role == "admin" and role != "admin" and target.profile_editor:
        # L66 (M1) · a demoted admin loses the Company profile's edit right unless an admin grants it again: an
        # admin holds it by role, so a member flag left from before the promotion must not hand it back. RW5: the
        # clearing is recorded, so the trail and the export agree.
        target.profile_editor = False
        account_audit.record_account_action(
            db, org_id=admin.org_id, actor_email=admin.email, action="member.profile_editor_revoke",
            target=target.email)
    target.role = role
    account_audit.record_account_action(
        db, org_id=admin.org_id, actor_email=admin.email, action="member.role_change",
        target=target.email, detail={"role": role})
    db.commit()
    return {"status": "role_changed", "id": str(target.id), "role": target.role}


class ProfileEditorRequest(BaseModel):
    editor: bool


@router.post("/v1/auth/users/{user_id}/profile-editor", dependencies=[Depends(require_step_up_user)])
def set_profile_editor(
    user_id: str,
    payload: ProfileEditorRequest,
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """L66 (M1) · grant a member the Company profile's edit right, or take it back. An admin and the step-up a role
    change takes. An admin target is refused: admins always hold the right, so the last admin keeps it. A request
    that changes nothing records nothing."""
    target = _target_user(user_id, admin, db)
    if target.role == "admin":
        raise HTTPException(status_code=409, detail="admins always hold the company profile edit right")
    if bool(target.profile_editor) == payload.editor:
        return {"status": "unchanged", "id": str(target.id), "profile_editor": payload.editor}
    target.profile_editor = payload.editor
    if payload.editor:
        account_audit.record_account_action(
            db, org_id=admin.org_id, actor_email=admin.email, action="member.profile_editor_grant",
            target=target.email)
    else:
        account_audit.record_account_action(
            db, org_id=admin.org_id, actor_email=admin.email, action="member.profile_editor_revoke",
            target=target.email)
    db.commit()
    return {"status": "granted" if payload.editor else "revoked", "id": str(target.id),
            "profile_editor": payload.editor}


@router.post("/v1/auth/users/{user_id}/enable")
def enable_user(
    user_id: str,
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """Re-enable a previously disabled user in this org."""
    target = _target_user(user_id, admin, db)
    target.disabled = False
    # #503 · disabling only held the sessions while the flag was set; re-enabling must not bring them back.
    end_user_sessions(db, target.id)
    account_audit.record_account_action(
        db, org_id=admin.org_id, actor_email=admin.email, action="member.enable",
        target=target.email)
    db.commit()
    return {"status": "enabled", "id": str(target.id)}


@router.post("/v1/auth/users/{user_id}/resend-invite")
def resend_invite(
    user_id: str,
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """Re-send the set-password / invite link to a user who hasn't finished setup."""
    target = _target_user(user_id, admin, db)
    if target.disabled:
        raise HTTPException(status_code=400, detail="enable the user before re-inviting")
    password_reset.issue_reset(db, target, target.email,
                               password_reset.sign_in_url(), invite=True)
    return {"status": "invite_sent", "id": str(target.id)}


# ─────────────────── MFA self-enrollment (P1 · §D) ──────────────────────────

class MfaCodeRequest(BaseModel):
    code: str


class MfaDisableRequest(BaseModel):
    password: str


@router.post("/v1/auth/mfa/enroll")
@limiter.limit("6/minute")
def mfa_enroll(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    """Start self-enrollment: email the logged-in user a one-time code they confirm
    at /v1/auth/mfa/enable to switch two-factor on. Reuses the login OTP machinery.

    #458 · its code has a row of its own (`mfa_enable`), no longer the login slot, so a session can neither
    replace nor burn a login code pending in another browser. The email is the one it always was."""
    code = mfa.issue_row_code(db, VerificationCode, "mfa_enable", user_id=user.id, org_id=user.org_id)
    mfa.send_enable_code_email(user.email, code)      # #469 item 3 · it says what the code is for
    return {"status": "code_sent"}


@router.post("/v1/auth/mfa/enable")
@limiter.limit("10/minute")
def mfa_enable(payload: MfaCodeRequest, request: Request, user: User = Depends(require_user),
               db: Session = Depends(get_db)):
    """Confirm the emailed code and turn two-factor ON for this account."""
    row = mfa.latest_code_row(db, VerificationCode, "mfa_enable", user_id=user.id)
    verdict = mfa.WRONG if row is None else mfa.check_code(
        db, row, payload.code, hash_attr="code_hash", expires_attr="expires_at",
        failed_attr="failed_codes", consumed_attr="consumed_at")
    if verdict == mfa.BURNED:
        raise HTTPException(status_code=429, detail=mfa.BURNED_DETAIL)
    if verdict != mfa.OK:
        raise HTTPException(status_code=403, detail="that code is invalid or expired")
    user.mfa_enabled = True
    account_audit.record_account_action(
        db, org_id=user.org_id, actor_email=user.email, action="mfa.enable")
    db.commit()
    return {"status": "mfa_enabled"}


@router.post("/v1/auth/mfa/disable", dependencies=[Depends(require_step_up_user)])
def mfa_disable(payload: MfaDisableRequest, user: User = Depends(require_user),
                db: Session = Depends(get_db)):
    """Turn two-factor OFF — re-checks the account password as a step-up guard."""
    if not bcrypt.checkpw(payload.password.encode("utf-8"),
                          user.password_hash.encode("utf-8")):
        raise HTTPException(status_code=403, detail="password is incorrect")
    mfa.clear_code(user)
    user.mfa_enabled = False
    account_audit.record_account_action(
        db, org_id=user.org_id, actor_email=user.email, action="mfa.disable")
    db.commit()
    return {"status": "mfa_disabled"}
