"""Lane intern part B · the internships page's application (foxy-extras `plans/sale-page-internships.md`, section 5's
B2 to B6 and Amendment 1's D5, D6, D9, D11, D16, A1.4 and A1.6).

POST /v1/internships, UNAUTHENTICATED, as `/v1/leads`: the sale site's internships page sends one `multipart/form-data`
application through `foxySky.api()`, with no credentials, so no session cookie travels and the CSRF middleware has
nothing to hold (`middleware/csrf.py`).

The wire, field by field (the page's own values; B2's rules):
  full_name (120), email (320), phone (24, WhatsApp), university (160), degree_year (120): required;
  city (80), link (500, http or https): optional;
  areas: one to three of `ux`, `cy`, `mk`; cyber_side: `problem` or `solution`, exactly when `cy` is chosen;
  marketing_roles: any of the page's four, only with `mk`;
  hours_per_week: a whole number from 2 to 40; mondays: the page's three answers; join_from: its two places;
  cv: a file; cover_letter: a file, or cover_letter_text: written words (4,000 characters at most), never both;
  consent: `yes`.

Answers: 201 `{"status": "received"}`. A refusal names every field or file and its reason at once, 400
`{"detail": "application_refused", "errors": [{"field": ..., "code": ...}]}`: `missing`, `too_long`, `invalid`,
`not_allowed` (an answer that belongs to an area not chosen), `duplicate`, `unknown` (a field the page does not
send), `both` (a letter file and written words); a file's code is `app.file_checks`': `kind`, `size`, `empty`,
`active`, `password` or `unreadable`. The page puts each into A1.6's words and names the level to go back to. A body
that is not a form, or one Starlette's parser refuses, is 400 `{"detail": "form_unreadable"}`; past the limit, 429;
at the stored-files ceiling, 503 `{"detail": "applications_paused"}` (read as the request starts, and again under a
lock as it is stored, so requests side by side cannot pass it: Amendment 4's RB8); when both check slots stay taken
for CHECK_WAIT_SECONDS, 503 `{"detail": "applications_busy"}` (RB6: at most two files' checks run at once, the API
being one process), at once when CHECK_WAITERS already wait (Amendment 5's RC10), and when another holds the
ceiling's lock past CEILING_LOCK_TIMEOUT_MS (RC8). A body over 11 MiB is the middleware's 413 and one with no length
its 411 (`middleware/security.py`), both before anything here runs. An application the database fails to store raises
`ApplicationNotStored`, which carries none of its answers (RB7), and is the site's usual 500.

The order is the point (D6): the route takes `request` alone, so slowapi counts it before the body is read (a refused
request is never received whole), then the ceiling is read (D11 b), then Starlette's own parser reads the form with
its limits, closed on every path. Every file is checked in memory before anything is stored; one refused file refuses
the application. Nothing here logs an answer or a file name; `email.send_email` logs the address it sends to, as it
does for a lead."""

from __future__ import annotations

import asyncio
import hashlib
import threading
import time
import unicodedata

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from sqlalchemy import func, select, text
from sqlalchemy.exc import OperationalError
from starlette.background import BackgroundTasks
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import UploadFile
from starlette.exceptions import HTTPException as StarletteHTTPException

from .. import email as email_mod, email_templates as et, file_checks
from ..config import get_settings
from ..db import SessionLocal
from ..models import InternshipApplication, StaffUser
from .logs import limiter          # the app's one Limiter, reset between tests by the integration conftest

router = APIRouter()

#: D11 b · the stored files' sizes, summed: at or over it the route refuses before it reads a body. About 70 MB live
#: at Step 0's guess (300 applications a year); the ceiling keeps a flood of uploads from filling the ledger's disk.
STORED_CEILING_BYTES = 200 * 1024 * 1024
#: RB6 · at most this many requests check their files at once (the API is one uvicorn process); one waits for a slot
#: at most CHECK_WAIT_SECONDS, then is told the site is busy. RC10 · at most CHECK_WAITERS wait (each holds its files'
#: bytes while it waits); one more is told at once
CHECK_SLOTS = 2
CHECK_WAIT_SECONDS = 30.0
CHECK_WAITERS = 8
_check_slots = threading.BoundedSemaphore(CHECK_SLOTS)
_waiting = 0
_waiting_lock = threading.Lock()                       # (a test client runs each request on an event loop of its own)
#: RB8 · the stored total re-read under this transaction-level lock (two keys, a namespace and 0, as the worker's);
#: RC8 · waited for at most CEILING_LOCK_TIMEOUT_MS (as `admin_chain.take_admin_chain_lock` waits), then busy
_CEILING_LOCK = text("SELECT pg_advisory_xact_lock(hashtext('foxy.internship_ceiling'), 0)")
CEILING_LOCK_TIMEOUT_MS = 5000
#: D6 · Starlette's parser: two files, every other part a field of at most 16 KB (4,000 characters of letter, four
#: bytes each at most, fit).
FORM_LIMITS = {"max_files": 2, "max_fields": 24, "max_part_size": 16 * 1024}
#: the page's names for its three paths, in its order (the alert says them, A1.6)
AREAS = {"ux": "UI/UX design", "cy": "Cyber research", "mk": "Marketing"}
CYBER_SIDES = ("problem", "solution")
MARKETING_ROLES = ("Video generation", "Video editing", "Running campaigns", "Keeping our pages active")
MONDAYS = ("Every Monday", "Most Mondays", "Mondays don't work")
JOIN_FROM = ("In person at GIKI", "Online")
#: which consent sentence an application was sent under (B1's, naming the 6 months)
CONSENT_WORDS = "1: kept 6 months to consider me, as the Privacy Policy says"

_LENGTHS = {"full_name": 120, "email": 320, "phone": 24, "university": 160, "degree_year": 120, "city": 80,
            "link": 500, "cover_letter_text": 4000}
_REQUIRED = ("full_name", "email", "phone", "university", "degree_year", "hours_per_week", "mondays", "join_from",
             "consent")
_SINGLE = ("full_name", "email", "phone", "university", "degree_year", "city", "link", "cyber_side",
           "hours_per_week", "mondays", "join_from", "cover_letter_text", "consent")
_LISTS = ("areas", "marketing_roles")
_FILES = ("cv", "cover_letter")
_KNOWN = frozenset(_SINGLE + _LISTS + _FILES)


class ApplicationNotStored(Exception):
    """RB7 · the database did not store an application. Raised outside the failure's own handler, so it carries no
    cause or context: the engine's error holds the statement's parameters (the answers, the CV's first bytes), and
    nothing here may log one."""


def _refused(errors: list) -> JSONResponse:
    return JSONResponse({"detail": "application_refused",
                         "errors": [{"field": f, "code": c} for f, c in errors]}, status_code=400)


@router.post("/v1/internships", status_code=201)
@limiter.limit("3/minute;10/hour")
async def apply_for_internship(request: Request):
    """One application (the module's docstring says the wire and the answers)."""
    if await run_in_threadpool(_stored_bytes) >= STORED_CEILING_BYTES:
        return JSONResponse({"detail": "applications_paused"}, status_code=503)
    if not request.headers.get("content-type", "").lower().startswith("multipart/form-data"):
        return JSONResponse({"detail": "form_unreadable"}, status_code=400)
    try:
        form = await request.form(**FORM_LIMITS)
    except StarletteHTTPException:
        return JSONResponse({"detail": "form_unreadable"}, status_code=400)
    try:
        errors, answers = _read_answers(form)
        uploads = {}
        for name in _FILES:
            got = form.getlist(name)
            if len(got) > 1:
                errors.append((name, "duplicate"))
            elif got and not isinstance(got[0], UploadFile):
                errors.append((name, "invalid"))
            elif got and not _left_empty(got[0]):
                # a bounded read: one byte past the limit is enough to know it is over (the body ceiling bounds all)
                uploads[name] = (got[0].filename or "", await got[0].read(file_checks.MAX_FILE_BYTES + 1))
        letter_text = answers.get("cover_letter_text")
        if "cv" not in uploads and not any(f == "cv" for f, _ in errors):
            errors.append(("cv", "missing"))
        if "cover_letter" in uploads and letter_text:
            errors.append(("cover_letter", "both"))
        elif "cover_letter" not in uploads and not letter_text and not any(
                f in ("cover_letter", "cover_letter_text") for f, _ in errors):
            errors.append(("cover_letter", "missing"))
        checked = {}
        if uploads:
            if not await _take_slot():
                return JSONResponse({"detail": "applications_busy"}, status_code=503)
            try:
                checked = await run_in_threadpool(_check_files, uploads)
            finally:
                _check_slots.release()
        errors += [(name, code) for name, (code, _) in checked.items() if code not in ("pdf", "docx")]
    finally:
        await form.close()                                  # its spooled files removed, on every path
    if errors:
        return _refused(sorted(set(errors)))
    outcome = await run_in_threadpool(_store, answers, uploads, checked)
    if outcome == "paused":
        return JSONResponse({"detail": "applications_paused"}, status_code=503)
    if outcome == "busy":
        return JSONResponse({"detail": "applications_busy"}, status_code=503)
    tasks = BackgroundTasks()
    tasks.add_task(_notify, [a for a in AREAS if a in answers["areas"]], answers["email"])
    return JSONResponse({"status": "received"}, status_code=201, background=tasks)


async def _take_slot() -> bool:
    """RB6 · one of the CHECK_SLOTS, waited for without holding a thread (a request waiting must not take one of the
    threads every other route runs on); False after CHECK_WAIT_SECONDS. RC10 · False at once when CHECK_WAITERS
    already wait."""
    global _waiting
    if _check_slots.acquire(blocking=False):
        return True
    with _waiting_lock:
        if _waiting >= CHECK_WAITERS:
            return False
        _waiting += 1
    try:
        deadline = time.monotonic() + CHECK_WAIT_SECONDS
        while not _check_slots.acquire(blocking=False):
            if time.monotonic() >= deadline:
                return False
            await asyncio.sleep(0.05)
        return True
    finally:
        with _waiting_lock:
            _waiting -= 1


def _left_empty(upload: UploadFile) -> bool:
    """A file input left empty: the browser sends a part with no file name and no bytes."""
    return not upload.filename and not upload.size


def _check_files(uploads: dict) -> dict:
    out = {}
    for name, (_, data) in uploads.items():
        try:
            out[name] = (file_checks.check(data), None)
        except file_checks.Refused as refused:
            out[name] = (refused.code, None)
    return out


def _read_answers(form) -> tuple:
    """B2's rules, every field: the errors, and the answers as they will be stored."""
    errors, got = [], {}
    for key in dict.fromkeys(form.keys()):
        if key not in _KNOWN:
            errors.append((key[:64], "unknown"))
    for name in _SINGLE:
        values = form.getlist(name)
        if len(values) > 1:
            errors.append((name, "duplicate"))
            continue
        if values and not isinstance(values[0], str):
            errors.append((name, "invalid"))
            continue
        value = values[0] if values else ""
        if name == "cover_letter_text":
            value = value.replace("\r\n", "\n").replace("\r", "\n").strip()
        else:
            value = value.strip()
        if not value:
            if name in _REQUIRED:
                errors.append((name, "missing"))
            continue
        code = _judge(name, value)
        if code:
            errors.append((name, code))
        else:
            got[name] = value
    areas = form.getlist("areas")
    area_error = _judge_list("areas", areas, AREAS, required=True)
    if area_error:
        errors.append(("areas", area_error))
    else:
        got["areas"] = list(areas)
        side_given = "cyber_side" in got or any(f == "cyber_side" for f, _ in errors)
        if "cy" in areas and not side_given:
            errors.append(("cyber_side", "missing"))
        elif "cy" not in areas and side_given:
            errors = [e for e in errors if e[0] != "cyber_side"] + [("cyber_side", "not_allowed")]
        roles = form.getlist("marketing_roles")
        role_error = _judge_list("marketing_roles", roles, MARKETING_ROLES, required=False)
        if roles and "mk" not in areas:
            errors.append(("marketing_roles", "not_allowed"))
        elif role_error:
            errors.append(("marketing_roles", role_error))
        else:
            got["marketing_roles"] = list(roles)
    return errors, got


def _judge(name: str, value: str) -> str | None:
    """One single answer's code, or None when it is kept."""
    if len(value) > _LENGTHS.get(name, 64):
        return "too_long"
    allowed = "\n\t" if name == "cover_letter_text" else ""
    if any(unicodedata.category(c) == "Cc" and c not in allowed for c in value):
        return "invalid"
    if name == "email":
        local, at, domain = value.partition("@")
        ok = (at and local and "@" not in domain and "." in domain.strip(".") and not domain.startswith(".")
              and not domain.endswith(".") and not any(c.isspace() for c in value))
        return None if ok else "invalid"
    if name == "phone":
        digits = sum(c.isdigit() for c in value)
        ok = (digits >= 7 and all(c in "0123456789 ()-" for c in value.removeprefix("+")) and value.isascii())
        return None if ok else "invalid"
    if name == "link":
        ok = (value.casefold().startswith(("http://", "https://")) and len(value.split("//", 1)[1]) > 0
              and not any(c.isspace() for c in value))
        return None if ok else "invalid"
    if name == "hours_per_week":
        return None if value.isascii() and value.isdigit() and 2 <= int(value) <= 40 else "invalid"
    if name == "cyber_side":
        return None if value in CYBER_SIDES else "invalid"
    if name == "mondays":
        return None if value in MONDAYS else "invalid"
    if name == "join_from":
        return None if value in JOIN_FROM else "invalid"
    if name == "consent":
        return None if value == "yes" else "invalid"
    return None


def _judge_list(name: str, values: list, choices, *, required: bool) -> str | None:
    if any(not isinstance(v, str) for v in values) or any(v not in choices for v in values):
        return "invalid"
    if len(set(values)) != len(values):
        return "duplicate"
    if required and not values:
        return "missing"
    return None


def _stored_bytes() -> int:
    db = SessionLocal()
    try:
        return _stored_in(db)
    finally:
        db.close()


def _stored_in(db) -> int:
    return int(db.execute(select(func.coalesce(func.sum(
        InternshipApplication.cv_size + func.coalesce(InternshipApplication.letter_size, 0)), 0))).scalar_one())


def _take_ceiling_lock(db) -> bool:
    """RB8's lock for the rest of this transaction, waited for at most CEILING_LOCK_TIMEOUT_MS (RC8): False when the
    wait ran out (55P03), the transaction then rolled back. The bound is SET LOCAL and reset once the lock is held,
    as `admin_chain.take_admin_chain_lock` does (interpolated, a bare integer of milliseconds: SET takes no
    parameter). Any other error propagates."""
    db.execute(text("SET LOCAL lock_timeout = %d" % int(CEILING_LOCK_TIMEOUT_MS)))
    try:
        db.execute(_CEILING_LOCK)
    except OperationalError as exc:
        if getattr(getattr(exc, "orig", None), "sqlstate", None) != "55P03":     # lock_not_available
            raise
        db.rollback()
        return False
    db.execute(text("SET LOCAL lock_timeout = DEFAULT"))
    return True


def _store(answers: dict, uploads: dict, checked: dict) -> str:
    """Store one application: `stored`, or `paused` when it would take the stored files past STORED_CEILING_BYTES,
    read inside the insert's own transaction under a transaction-level advisory lock (RB8), so two requests side by
    side cannot both pass it; `busy` when another held that lock past CEILING_LOCK_TIMEOUT_MS (RC8: a stalled holder
    no longer queues every store on the pooled connections the /v1 routes share). A failure raises
    ApplicationNotStored with nothing of the application in it (RB7)."""
    cv_name, cv = uploads["cv"]
    letter = uploads.get("cover_letter")
    row = InternshipApplication(
        full_name=answers["full_name"], email=answers["email"], phone=answers["phone"],
        university=answers["university"], degree_year=answers["degree_year"], city=answers.get("city"),
        link=answers.get("link"), areas=answers["areas"], cyber_side=answers.get("cyber_side"),
        marketing_roles=answers.get("marketing_roles", []), hours_per_week=int(answers["hours_per_week"]),
        mondays=answers["mondays"], join_from=answers["join_from"],
        cover_letter_text=None if letter else answers.get("cover_letter_text"),
        cv_bytes=cv, cv_name=_given_name(cv_name), cv_kind=checked["cv"][0], cv_size=len(cv),
        cv_sha256=hashlib.sha256(cv).hexdigest(), consent_words=CONSENT_WORDS,
    )
    if letter:
        row.letter_bytes, row.letter_name = letter[1], _given_name(letter[0])
        row.letter_kind, row.letter_size = checked["cover_letter"][0], len(letter[1])
        row.letter_sha256 = hashlib.sha256(letter[1]).hexdigest()
    size = len(cv) + (len(letter[1]) if letter else 0)
    outcome, failure = None, "unknown"
    db = SessionLocal()
    try:
        if not _take_ceiling_lock(db):
            outcome = "busy"
        elif _stored_in(db) + size > STORED_CEILING_BYTES:
            db.rollback()
            outcome = "paused"
        else:
            db.add(row)
            db.commit()
            outcome = "stored"
    except Exception as exc:                                # noqa: BLE001 (its parameters must not travel on)
        outcome, failure = None, type(exc).__name__         # its class alone: the operator's clue, no answer in it
    finally:
        db.close()
    if outcome is None:
        raise ApplicationNotStored(f"an internship application was not stored ({failure})")
    return outcome


def _given_name(name: str) -> str:
    """The file's name as the applicant's browser gave it, cut to the column; a NUL (which Postgres cannot keep in
    text) becomes U+FFFD. Shown in the console as text, never in a header (A1.4 5)."""
    return name.replace("\x00", "�")[:255]


def _notify(areas: list, applicant: str) -> None:
    """D9 and A1.6 · the alert to every enabled superadmin, naming no applicant (an email outlives the 6 months), and
    the applicant's confirmation. Best effort, after the answer: `send_email` never raises."""
    db = SessionLocal()
    try:
        recipients = [s.email for s in db.execute(
            select(StaffUser).where(StaffUser.platform_role == "superadmin", StaffUser.disabled.is_(False))
        ).scalars().all()]
    except Exception:                       # noqa: BLE001 (an alert must not fail the confirmation)
        recipients = []
    finally:
        db.close()
    names = ", ".join(AREAS[a] for a in areas)
    link = get_settings().admin_url + "#/internships"
    alert_html, alert_text = et.layout(
        title="New internship application",
        preheader="An internship application came in.",
        blocks=[et.paragraph("An internship application came in."), et.paragraph(f"Areas: {names}."),
                et.paragraph(f"Open it in the staff console: {link}")],
        surface="staff",
    )
    for to in dict.fromkeys(r for r in recipients if r):
        email_mod.send_email(to=to, subject="New internship application", html=alert_html, text=alert_text)
    conf_html, conf_text = et.layout(
        title="We got your application",
        preheader="Thanks for applying for an internship at Foxy Audit.",
        blocks=[et.paragraph("Thanks for applying for an internship at Foxy Audit."),
                et.paragraph("Your application is with our team. We keep it for 6 months and then delete it, as our "
                             "Privacy Policy says.")],
        surface="customer",
    )
    email_mod.send_email(to=applicant, subject="We got your application · Foxy Audit", html=conf_html,
                         text=conf_text)
