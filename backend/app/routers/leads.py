"""Public marketing endpoints (site 1 → the backend).

POST /v1/leads   — capture a signup/lead from the marketing site (funnel entry).
POST /v1/track   — a lightweight marketing-page visit beacon → one traffic_events
                   row with site='marketing' (anonymous, org_id NULL).

Both are UNAUTHENTICATED and rate-limited (they face the public internet). They
store no secrets; the beacon hashes IP/UA with the server pepper like the traffic
middleware, and keeps only the path (no query string).
"""

from __future__ import annotations

import logging
import uuid

from fastapi import APIRouter, BackgroundTasks, Depends, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .. import email as email_mod, email_templates as et
from ..auth import hash_key
from ..db import SessionLocal, get_db
from ..models import MarketingLead, StaffUser, TrafficEvent
from .logs import limiter          # reuse the app's single Limiter instance

router = APIRouter()
log = logging.getLogger("foxy.leads")
#: #586 · how often `upsert_lead` reads and inserts before it gives up on a lead whose every winner was churned.
_INSERT_TRIES = 3
#: 0013's partial unique index: one live (not churned) lead per address. Its refusal is the insert race.
_LIVE_LEAD_INDEX = "uq_leads_email_active"

# Sources whose messages are high-priority: they page every superadmin on arrival
# and sort to the top of the admin inbox (see admin_inbox._is_priority).
# "security" (#15, owner decision (c) 2026-09-21): report-abuse.html's report form
# posts with it, beside the security@ mailbox that stays the RFC 9116 route — a
# vulnerability report is read at incident cadence, not sales cadence.
PRIORITY_SOURCES = {"enterprise", "demo", "partnership", "security"}
# Founder alerts for priority contacts always also go to the team's shared inbox,
# regardless of which superadmins happen to be registered.
FOUNDER_ALERT_EMAIL = "foxyaudit@gmail.com"


def _notify_priority_contact(name: str | None, email_addr: str, message: str | None,
                             source: str | None = None,
                             priority: bool = True) -> None:
    """Best-effort alert for a new message-bearing contact — runs as a
    BackgroundTask so it never blocks /v1/leads. Emails every ENABLED superadmin at
    their registered staff address, plus a confirmation to the sender. send_email
    already swallows its own errors; we only guard the DB read.

    ⚠ W4 (owner: "Contact Us doesn't work"): this used to fire only for
    PRIORITY_SOURCES, so a support note from contact.html returned 200, showed
    the sender a green "Got it", landed in the admin inbox — and emailed
    NOBODY, in either direction. Every message-bearing lead now notifies;
    `priority` only changes how the alert is titled, and the inbox's
    priority sorting (admin_inbox._is_priority) is untouched."""
    db = SessionLocal()
    try:
        recipients = [s.email for s in db.execute(
            select(StaffUser).where(StaffUser.platform_role == "superadmin",
                                    StaffUser.disabled.is_(False))
        ).scalars().all()]
    except Exception:                       # noqa: BLE001 — notification is best-effort
        recipients = []
    finally:
        db.close()
    # Always include the team's shared inbox, deduped, even if no superadmin matches.
    recipients = list(dict.fromkeys([r for r in recipients if r] + [FOUNDER_ALERT_EMAIL]))

    label = {"partnership": "partnership", "enterprise": "enterprise",
             "demo": "demo", "support": "support", "security": "security"}.get(
                 (source or "").strip().lower(), "contact")
    who = (name or email_addr or "Someone").strip()
    body = (message or "").strip()
    body_paras = [et.paragraph(ln.strip()) for ln in body.split("\n") if ln.strip()] \
        or [et.muted("(no message body)")]
    alert_html, alert_text = et.layout(
        title=(f"Priority {label} inquiry" if priority else f"New {label} message"),
        preheader=f"{who} <{email_addr}> sent a priority {label} inquiry.",
        blocks=[
            et.paragraph(f"{who} <{email_addr}> sent a priority {label} inquiry:"),
            et.divider(),
            *body_paras,
            et.divider(),
            et.muted("Open it in the admin inbox to claim & reply."),
        ],
        surface="staff",
    )
    alert_subject = (f"\U0001f534 Priority {label.capitalize()}: {who}" if priority
                     else f"\U0001f4e8 {label.capitalize()}: {who}")
    for r in recipients:
        email_mod.send_email(to=r, subject=alert_subject, html=alert_html, text=alert_text)

    conf_html, conf_text = et.layout(
        title="We got your message",
        preheader="Thanks for reaching out to Foxy Audit. Your message is with our team.",
        blocks=[
            et.paragraph("Thanks for reaching out to Foxy Audit."),
            et.paragraph("Your message is with our team and we'll get back to you shortly."),
        ],
        surface="customer",
    )
    email_mod.send_email(to=email_addr, subject="We got your message · Foxy Audit",
                         html=conf_html, text=conf_text)


class LeadRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    name: str | None = Field(default=None, max_length=255)
    company: str | None = Field(default=None, max_length=255)
    source: str | None = Field(default=None, max_length=64)
    subject: str | None = Field(default=None, max_length=128)
    message: str | None = Field(default=None, max_length=4000)
    utm_campaign: str | None = Field(default=None, max_length=128)
    utm_source: str | None = Field(default=None, max_length=128)
    utm_medium: str | None = Field(default=None, max_length=128)


class LeadResponse(BaseModel):
    status: str
    id: str


class TrackRequest(BaseModel):
    path: str = Field(default="/", max_length=512)
    referrer: str | None = Field(default=None, max_length=512)
    visitor_id: str | None = None
    session_id: str | None = None


def _maybe_uuid(v: str | None):
    if not v:
        return None
    try:
        return uuid.UUID(str(v))
    except ValueError:
        return None


@router.post("/v1/leads", response_model=LeadResponse)
@limiter.limit("20/minute")
def create_lead(payload: LeadRequest, request: Request, background: BackgroundTasks,
                db: Session = Depends(get_db)):
    """Record a marketing lead. If an ACTIVE lead already exists for this email,
    update its details instead of duplicating (matches the partial-unique index).

    #550 · no captcha: book-a-demo.html sends no token since reCAPTCHA left it (2026-08-13), so a server check
    keyed on a secret would refuse every demo request the day the secret was set. The form keeps its honeypot."""
    return upsert_lead(db, background, payload)


def upsert_lead(db: Session, background: BackgroundTasks,
                payload: LeadRequest, keep_existing: bool = False) -> LeadResponse:
    """The lead write behind `/v1/leads`, and behind the dashboard's Book a demo
    (`billing.demo_request_create`, pre-paddle P1), which is already signed in
    and so carries no captcha. One path, so a demo asked for in the app lands in
    the same inbox, with the same priority email, as one sent from the site.

    ``keep_existing`` (rework 2) is Book a demo's: one live lead per address (the
    partial-unique index), so a request from someone already in the pipeline goes
    BESIDE their lead, as a labelled note on its message, and their company, name,
    source, subject and campaign stay as staff and the site recorded them. Without
    it the request rewrote an enterprise lead's company to the workspace's name and
    its source to ``demo``."""
    email = payload.email.strip().lower()
    # #586 · read, then insert, up to `_INSERT_TRIES` times: a lost race whose winner staff churned in the same
    # instant leaves no live lead to add to, and the churned row no longer holds the address, so the request
    # inserts again rather than answering "updated" with its note and email dropped.
    for _ in range(_INSERT_TRIES):
        existing = _live_lead_locked(db, email)
        if existing is not None:
            return _merge_into(db, background, existing, payload, email, keep_existing)

        lead = MarketingLead(
            email=email, name=payload.name, company=payload.company, source=payload.source,
            subject=payload.subject, message=payload.message,
            utm_campaign=payload.utm_campaign, utm_source=payload.utm_source,
            utm_medium=payload.utm_medium,
        )
        db.add(lead)
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            # Code review of #586 · only the live-lead index's refusal is a lost race; any other constraint is an
            # error to see, not a race to retry and answer "updated" for.
            if getattr(getattr(exc.orig, "diag", None), "constraint_name", None) != _LIVE_LEAD_INDEX:
                raise
            # #570 · another request inserted this address first. Its row is the lead now, and this request's note
            # and priority email go into it exactly as if it had arrived second (the next read finds it); answering
            # "updated" with neither dropped a Book a demo that raced a public form.
            continue
        db.refresh(lead)
        _notify(background, payload, email)
        return LeadResponse(status="created", id=str(lead.id))
    log.warning("a lead lost the insert race %d times in a row, each winner churned; nothing recorded this time",
                _INSERT_TRIES)
    return LeadResponse(status="updated", id="")


def _live_lead_locked(db: Session, email: str) -> MarketingLead | None:
    """The address's live lead, locked until the caller commits (#570): the message is read, appended to and
    written back, and two appends at once without the lock kept only one note. `populate_existing` is the lock's
    other half (L3 rework 1, as billing.py's demo path): a session that already holds the lead gets the row it
    locked, not its cached attributes, so a note committed in between is appended to, never overwritten."""
    return db.execute(
        select(MarketingLead).where(
            func.lower(MarketingLead.email) == email,
            MarketingLead.status != "churned",
        ).with_for_update().execution_options(populate_existing=True)
    ).scalars().first()


def _merge_into(db: Session, background: BackgroundTasks, existing: MarketingLead,
                payload: LeadRequest, email: str, keep_existing: bool) -> LeadResponse:
    """A request for an address that already has a live lead: the update, the labelled note and the email, one
    path for a repeat and for an insert that lost the race (#570)."""
    if not keep_existing:
        existing.name = payload.name or existing.name
        existing.company = payload.company or existing.company
        existing.source = payload.source or existing.source
        existing.subject = payload.subject or existing.subject
    if payload.message and payload.message.strip():
        new_msg = payload.message.strip()
        if existing.message and new_msg not in existing.message:
            # Preserve prior messages (e.g. multiple support notes) instead of
            # overwriting: append with a label, keep the most recent ~16k chars.
            label = payload.subject or existing.source or "message"
            existing.message = (existing.message.rstrip() + f"\n\n--- {label} ---\n" + new_msg)[-16000:]
        elif not existing.message:
            existing.message = new_msg
    if not keep_existing:
        existing.utm_campaign = payload.utm_campaign or existing.utm_campaign
        existing.utm_source = payload.utm_source or existing.utm_source
        existing.utm_medium = payload.utm_medium or existing.utm_medium
    db.commit()
    _notify(background, payload, email)
    return LeadResponse(status="updated", id=str(existing.id))


def _notify(background: BackgroundTasks, payload: LeadRequest, email: str) -> None:
    """The founders' email for a request that carries a message (priority sources page every superadmin)."""
    if payload.message and payload.message.strip():
        is_priority = (payload.source or "").strip().lower() in PRIORITY_SOURCES
        background.add_task(_notify_priority_contact, payload.name, email,
                            payload.message, payload.source, is_priority)


@router.post("/v1/track")
@limiter.limit("120/minute")
def track(payload: TrackRequest, request: Request, db: Session = Depends(get_db)):
    """Marketing-site visit beacon → one anonymous 'marketing' traffic_events row."""
    referrer = payload.referrer or request.headers.get("referer")
    if referrer:
        referrer = referrer.split("?", 1)[0][:512]
    ev = TrafficEvent(
        site="marketing", path=payload.path.split("?", 1)[0][:512], method="GET",
        status_code=200,
        ip_hash=hash_key(request.client.host) if request.client else None,
        ua_hash=hash_key(request.headers.get("user-agent")) if request.headers.get("user-agent") else None,
        referrer=referrer, visitor_id=_maybe_uuid(payload.visitor_id),
        session_id=_maybe_uuid(payload.session_id),
    )
    db.add(ev)
    db.commit()
    return {"status": "ok"}
