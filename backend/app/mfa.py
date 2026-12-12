"""Shared email-OTP MFA helpers for BOTH logins — the staff/admin console
(auth_staff) and the customer dashboard (auth_human). The marketing site has no
MFA (account creation there can lean on Google/OAuth).

Opt-in per account via an `mfa_enabled` flag. The emailed 6-digit code is
single-use with a 5-minute TTL and is stored only as a keyed hash (`hash_code`). (Phase 5 · 5B.5)

#458 #448 · EVERY EMAILED CODE GETS ITS OWN ROW, A FIVE-GUESS CAP, A ROW LOCK AND A RATE LIMIT.
`weigh_code` is the one way a code is checked (D2): it locks the row that holds the code, compares in
constant time, counts a wrong guess, and burns the code at the fifth. It never commits: `check_code` adds the
commit for the customer's routes, and the staff routes record the outcome as an admin action first (rework 1). Only the LOGIN code lives on the
account (`mfa_code_*`), reachable only with the password; every purpose a session can reach has a row of
its own (`issue_row_code`, D1), so a stolen session can neither burn nor use a login code. The routes that
issue and check codes carry `@limiter.limit` (D3).

#467 · THE LOGIN CODE STEP PROVES THE PASSWORD STEP. Issuing a login code issues a random challenge beside it
(`new_challenge`), stored only as a hash and returned once, by the password step. The code step finds the one
account whose challenge it is (`challenged`: constant time, then again under the row's lock) before any code is
weighed, so a code alone is neither used, guessed nor burned by someone who never gave the password.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from . import email, email_templates as et
from .config import get_settings

TTL = timedelta(minutes=5)
#: #458 · wrong guesses one emailed code takes before it is burned: the handoff's number (iris-b2d).
MAX_WRONG_CODES = 5
#: #458 · the 429 a burned code answers, on every route that checks one, until a new code is issued.
BURNED_DETAIL = "Too many wrong codes. Request a new code."
#: `check_code`'s three answers.
OK, WRONG, BURNED = "ok", "wrong", "burned"
#: rework 1 · `weigh_code`'s two answers that change nothing: no live code to guess at, and a code burned before.
NO_CODE, STILL_BURNED = "no_code", "still_burned"
#: #467 · the code step's two refusals, both before any code is weighed, so neither counts a guess. MISSING is an
#: older app, or a page loaded before the deploy: it tells that person what to do. WRONG is the same for every email
#: (a used, replaced or invented challenge), so it says nothing about the account.
CHALLENGE_MISSING_DETAIL = ("This sign-in needs the latest version of the app. Reload the page, or update the "
                            "Foxy Audit desktop app, then sign in again.")
CHALLENGE_WRONG_DETAIL = "This sign-in has expired or was replaced by a newer one. Sign in again."
#: #469 item 2 · the staff console has no desktop app: its own wording for a missing challenge.
STAFF_CHALLENGE_MISSING_DETAIL = ("This sign-in needs the latest version of the staff console. Reload the page, "
                                  "then sign in again.")
#: #469 item 1 · every challenge refusal ends with these words, and the three clients read them as the sign-in
#: being over: they return to the password step with the server's sentence, as after a burned code.
SIGN_IN_AGAIN = "sign in again."


def new_otp() -> str:
    """A 6-digit numeric code. Patched in tests for determinism."""
    return f"{secrets.randbelow(1_000_000):06d}"


#: #589 · what every code hash is derived under. NEVER change it casually: a new label makes every code in flight
#: unmatchable, as the switch from the plain hash did (a code sent in the 5 minutes before that deploy was refused).
#: ⚠ IT OPENS WITH 0xff, ON PURPOSE (the security review): `auth.hash_key` is HMAC-SHA-256 under the same pepper with
#: no label, applied to text a stranger chooses (the traffic middleware hashes every User-Agent). With an ASCII label a
#: User-Agent of "<label>123456" stored this code's hash, so a million requests planted the whole table for a
#: database reader. No UTF-8 encoding of any text contains 0xff, so no `hash_key` input is a code hash's message.
_CODE_HASH_LABEL = b"\xfffoxy-audit emailed code v1:"


def hash_code(code: str) -> str:
    """#589 · the ONE hasher for every code and challenge stored here: HMAC-SHA-256 under API_KEY_PEPPER, the API
    keys' server-side secret, with its own label (which no other HMAC under the pepper can produce, see the label). A
    six-digit code has a million values, so a plain SHA-256 of it (as before #589) was reversed in under a second by
    anyone who could read a code table; without the pepper the stored hash says nothing. Every purpose goes through
    it: the sign-in code and challenge of both logins, the step-up, MFA-enable and key-regeneration rows, the desktop
    handoff's code, and the challenge a pending Google link waits on (`auth_google`, held in the signed session for
    the code step). Still 64 hex characters, so every `String(64)` code column holds it."""
    pepper = get_settings().api_key_pepper.encode("utf-8")
    return hmac.new(pepper, _CODE_HASH_LABEL + code.encode("utf-8"), hashlib.sha256).hexdigest()


def new_challenge() -> str:
    """#467 · a login challenge: 32 random bytes, URL-safe. Only its hash is ever stored."""
    return secrets.token_urlsafe(32)


def challenge_matches(stored_hash: str | None, challenge: str | None, *, challenge_hash: str | None = None) -> bool:
    """#467 · constant time: is `challenge` the one issued with this pending login code? L33 · #618 · or, with no
    challenge, is `challenge_hash` (one already hashed by `hash_code`, as a code step keeps it in the session)?"""
    if not stored_hash or not (challenge or challenge_hash):
        return False
    return hmac.compare_digest(stored_hash, hash_code(challenge) if challenge else challenge_hash)


def challenged(db, subjects, challenge: str | None, *, challenge_hash: str | None = None):
    """#467 D2 · the one account among `subjects` (every account on the email) whose login challenge this is, or
    None. Every candidate is compared, in constant time, so the timing does not say which one matched, and the code
    is then weighed against that account alone, never tried on every same-email account. No challenge, no account.

    L33 · #618 · the challenge as sent, or (when none is sent) its hash as a sign-in's code step kept it in the
    signed session (`auth_human.pending_code_step_hash`): the session keeps the hash only, which is all the check
    compares.

    The match is then locked, as `weigh_code` locks it (``FOR NO KEY UPDATE``), read again and compared again: a
    newer password step that replaced the challenge between the two reads is refused like any wrong challenge,
    and the code is weighed under a lock that already holds this one. A wrong challenge locks nothing."""
    if not (challenge or challenge_hash):
        return None
    matched = [s for s in subjects if challenge_matches(getattr(s, "mfa_challenge_hash", None), challenge,
                                                        challenge_hash=challenge_hash)]
    if len(matched) != 1:
        return None
    model = type(matched[0])
    locked = db.execute(
        select(model).where(model.id == matched[0].id).with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    ).scalar_one()
    return locked if challenge_matches(locked.mfa_challenge_hash, challenge, challenge_hash=challenge_hash) else None



def issue_code(db, subject, to_email: str) -> str:
    """Generate a code, store its hash + expiry on `subject` (which must expose
    mfa_code_hash / mfa_code_expires_at), commit, and email it via Brevo.

    #467 · and a challenge beside it, its hash on `subject.mfa_challenge_hash`: returned for the password step to
    hand back, once. A new code replaces both."""
    code, challenge = new_otp(), new_challenge()
    subject.mfa_code_hash = hash_code(code)
    subject.mfa_code_expires_at = datetime.now(timezone.utc) + TTL
    subject.mfa_failed_codes = 0            # #448 · a new code, and five new guesses
    subject.mfa_challenge_hash = hash_code(challenge)
    db.commit()
    send_code_email(to_email, code)
    return challenge


def issue_row_code(db, model, purpose: str, **owner) -> str:
    """#458 D1 · a code in its OWN row (`VerificationCode`, `StaffVerificationCode`), never the login slot.

    Every live code of this owner and purpose is spent first, so one row answers for the purpose; a new row
    starts a fresh count. `owner` is the row's owning columns (`user_id=` and `org_id=`, or `staff_user_id=`).
    Commits, and returns the plaintext for the caller's own email: each email says what its code is for."""
    now = datetime.now(timezone.utc)
    code = new_otp()
    db.query(model).filter(*(getattr(model, name) == value for name, value in owner.items()),
                           model.purpose == purpose, model.consumed_at.is_(None)
                           ).update({model.consumed_at: now}, synchronize_session=False)
    db.add(model(id=uuid.uuid4(), purpose=purpose, code_hash=hash_code(code), expires_at=now + TTL, **owner))
    db.commit()
    return code


def latest_code_row(db, model, purpose: str, **owner):
    """#458 · the newest row of this owner and purpose, whether live, used or burned, for `check_code`: so a
    burned code keeps answering "burned", and a used one "wrong", until a new code is issued."""
    return db.execute(
        select(model).where(*(getattr(model, name) == value for name, value in owner.items()),
                            model.purpose == purpose)
        .order_by(model.created_at.desc()).limit(1)
    ).scalar_one_or_none()


def weigh_code(db, row, code: str, *, hash_attr: str, expires_attr: str, failed_attr: str,
               consumed_attr: str | None = None) -> str:
    """#458 D2 · THE ONE WAY AN EMAILED CODE IS CHECKED, and it never commits (rework 1). Answers `OK`; `WRONG`,
    a wrong guess at a live code, counted; `BURNED`, the guess that burned it; and two that change nothing,
    `STILL_BURNED` (burned before) and `NO_CODE` (nothing live to guess at).

    * The row that holds the code is locked and re-read under the lock, as the handoff does (iris-b2d rework
      2), so concurrent guesses take turns and every one is counted. ``FOR NO KEY UPDATE``, the strength an
      UPDATE of these columns takes anyway: it still serialises the guesses, and it does not wait on the KEY
      SHARE lock an `admin_actions` insert holds on its staff member's row. With ``FOR UPDATE`` a staff code
      check holding the row while it waits for the audit chain, against the same staff member's other session
      holding the chain while it inserts, is a deadlock.
    * Once `MAX_WRONG_CODES` wrong guesses are counted, the code is burned, and every guess after it is
      refused, even the right code, until a new code is issued: the route replies 429 `BURNED_DETAIL`.
    * A guess is counted only against a LIVE code (present, unused, unexpired): a guess at no code aims at
      nothing, and must not bump the count of an account with no code pending.
    * The comparison is `code_matches` (constant time). The right code is used up and the count cleared.

    Where a code lives decides how it is used up. On the account (the login slot: `consumed_attr` None) its
    hash and expiry are cleared. In a row of its own (`consumed_attr` given) the row is marked consumed, since
    its hash is NOT NULL; the same marks a burned row spent.

    The caller commits, holding the lock until it does. A staff route records the outcome as an admin action
    FIRST: nothing may commit before it records, or a chain timeout's 503 ("Nothing was changed") is false
    (`test_admin_action_chain`). `check_code` is this and its commit, for the routes that record nothing."""
    model = type(row)
    locked = db.execute(
        select(model).where(model.id == row.id).with_for_update(key_share=True)
        .execution_options(populate_existing=True)
    ).scalar_one()
    now = datetime.now(timezone.utc)
    failed = getattr(locked, failed_attr) or 0
    if failed >= MAX_WRONG_CODES:
        return STILL_BURNED
    stored, expires = getattr(locked, hash_attr), getattr(locked, expires_attr)
    code = (code or "").strip()
    live = (stored is not None and expires is not None and expires >= now
            and (consumed_attr is None or getattr(locked, consumed_attr) is None))
    if not live or not code:
        return NO_CODE
    if code_matches(stored, expires, code):
        setattr(locked, failed_attr, 0)
        if consumed_attr is None:
            setattr(locked, hash_attr, None)
            setattr(locked, expires_attr, None)
        else:
            setattr(locked, consumed_attr, now)
        return OK
    failed += 1
    setattr(locked, failed_attr, failed)
    if failed >= MAX_WRONG_CODES:
        if consumed_attr is None:
            setattr(locked, hash_attr, None)
        else:
            setattr(locked, consumed_attr, now)
        return BURNED
    return WRONG


def check_code(db, row, code: str, *, hash_attr: str, expires_attr: str, failed_attr: str,
               consumed_attr: str | None = None) -> str:
    """#458 · `weigh_code` and its commit, for the routes that record no admin action: the customer's. Answers
    `OK`, `WRONG` or `BURNED`. Commits every answer but `OK`, so a count survives the error the route raises;
    `OK` is left for the route to commit with its own change, holding the lock until then: two right codes at
    once succeed once."""
    verdict = weigh_code(db, row, code, hash_attr=hash_attr, expires_attr=expires_attr, failed_attr=failed_attr,
                         consumed_attr=consumed_attr)
    if verdict == OK:
        return OK
    db.commit()
    return BURNED if verdict in (BURNED, STILL_BURNED) else WRONG


def send_code_email(to_email: str, code: str) -> None:
    """The sign-in code email the password login's MFA step sends."""
    html, plain = et.layout(
        title="Your sign-in code",
        preheader=f"Your Foxy Audit sign-in code is {code}",
        blocks=[
            et.paragraph("Use this one-time code to finish signing in to Foxy Audit."),
            et.code_block(code),
            et.muted("It expires in 5 minutes. If you didn't try to sign in, ignore this email."),
        ],
    )
    email.send_email(to=to_email, subject="Your Foxy Audit sign-in code", html=html, text=plain)


def send_enable_code_email(to_email: str, code: str) -> None:
    """#469 item 3 · the code that turns two-factor on, from the sign-in email's blocks: it says what it is for,
    as the staff one does (#468 item 1). Asked for from a signed-in session, so an unasked one means the session
    is someone else's."""
    html, plain = et.layout(
        title="Your code to turn on two-factor",
        preheader=f"Your Foxy Audit code to turn on two-factor is {code}",
        blocks=[
            et.paragraph("Use this one-time code to turn on two-factor sign-in for your Foxy Audit account."),
            et.code_block(code),
            et.muted("It expires in 5 minutes. If you didn't ask for it, someone may be signed in as you: sign out "
                     "everywhere and change your password."),
        ],
    )
    email.send_email(to=to_email, subject="Your Foxy Audit code to turn on two-factor", html=html, text=plain)


def code_matches(code_hash: str | None, expires_at, code: str) -> bool:
    """Constant-time: does `code` match an unexpired stored hash, wherever it lives? `weigh_code`'s comparison,
    and the desktop handoff's (#421), which keeps its own lock and cap. Nothing else compares a code (#458);
    `test_code_census.py` holds that."""
    now = datetime.now(timezone.utc)
    return bool(
        code_hash and expires_at
        and expires_at >= now
        and hmac.compare_digest(code_hash, hash_code(code))
    )


def clear_code(subject) -> None:
    subject.mfa_code_hash = None
    subject.mfa_code_expires_at = None
    subject.mfa_failed_codes = 0            # #448
    subject.mfa_challenge_hash = None       # #467
