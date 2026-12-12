"""Customer-facing account reads: billing history + usage rollups (Phase 4 #2).

The customer dashboard's window onto the same `invoices` table the admin site
reads cross-org, plus per-day usage aggregated from `audit_logs` itself. Auth is resolve_org (dashboard session cookie OR
SDK Bearer key) — both paths set the RLS GUC, and every query still carries an
explicit WHERE org_id because the app-level filter is the load-bearing tenant
isolation (the docker superuser role bypasses RLS).
"""

from __future__ import annotations

import json
import logging
import pathlib
import secrets
import struct
import uuid
from datetime import date, datetime, timedelta, timezone
from typing import Literal

from fastapi import (
    APIRouter, Depends, File, HTTPException, Query, Request, Response, UploadFile,
)
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import Date, cast, func, select
from sqlalchemy.orm import Session

from .. import (account_audit, billing_processor, billing_state, company_profile, ip_allow, login_history,
               user_notifications)
from ..anchor import latest_anchor
from ..auth import may_edit_profile, require_role, require_step_up_user, require_user, resolve_org
from ..config import get_settings
from ..db import get_db
from ..models import (KnownDevice, 
    AccountAction, AiSystem, ApiKey, AuditEvent, AuditLog, ChainAnchor, ExportJob,
    DeletionReceipt, HumanReview, Invoice, JudgePayloadDaily, LoginEvent, Notification, Organization, OrgPolicy,
    PaymentEvent, ProofCheck, ProofDigest,
    SsoConnection, StripeEvent, TermsAcceptance, UsageDaily, User, WebhookSubscription,
)
from ..proof import shown_time
from .logs import limiter          # the app's single Limiter instance
# ⚠ THE LEDGER PROJECTION IS IMPORTED, NOT RE-WRITTEN, AND THAT IS THE FIX FOR
# #269 RATHER THAN A TIDY-UP. This bundle used to carry its own nine-column
# picture of `audit_logs` while `verifier/foxy_verify.py` recomputes the hash
# over seventeen inputs — so the DSAR bundle could not be verified at all, and
# (because the verifier read `data.get("logs", [])`) reported `[OK] chain
# intact` over it having checked nothing. Two hand-maintained projections of one
# chain-bound table is the defect; one projection, shared with the export the
# verifier is documented against, is what stops it coming back. Adding a
# chain-hashed column now reaches BOTH exports or NEITHER.
#
# It does not weaken the "every section is an explicit field list" rule this
# endpoint depends on: `_export_row` is exactly such a list, over a table that
# holds no credential column, going to the same workspace that can already
# fetch it from GET /v1/logs/export.
from .logs import (
    BADGE_BREACH, EXPORT_PAGE_MAX, _anchor_export, _export_row, _page_export, _prev_chain_hash,
)

log = logging.getLogger("foxy.account")
router = APIRouter()


class InvoiceItem(BaseModel):
    id: str
    #: M3f — ADDITIVE. Both shipped clients (the dashboard's invoice table and
    #: `desktop/billing_data.invoice_rows`) read date/amount/currency/status/
    #: period and none of them reads `stripe_invoice_id`, so widening this
    #: response cannot break either. Checked before changing it.
    provider: str = "stripe"                 # stripe | paddle | manual
    #: What to show a customer who asks "which payment is this?" — the
    #: processor's own id, or the reference a staff member recorded.
    reference: str | None = None
    #: Optional since M3f: only a genuine Stripe invoice has one, and only a
    #: Stripe row can be resolved to a hosted PDF.
    stripe_invoice_id: str | None = None
    #: NULL when nobody recorded an amount — a staff activation records which
    #: payment was seen, not its size. The dashboard's receipt row reads "not
    #: stated" (L51), never zero. A Paddle transaction with no total writes no
    #: receipt at all (it logs a warning), so NULL here is a staff-recorded one.
    amount_cents: int | None = None
    currency: str
    status: str
    period_start: str | None = None
    period_end: str | None = None
    created_at: str | None = None


class UsageDay(BaseModel):
    day: str
    logs_count: int
    tokens_sum: int
    breach_count: int
    graded_count: int
    failed_count: int
    pending_count: int


class EvaluationAccess(BaseModel):
    label: str = "Premium judge access"
    active: bool
    capture_available: bool
    expires_at: str | None = None
    credits_total: int
    credits_used: int
    credits_remaining: int


class UsageQuota(BaseModel):
    plan_tier: str | None = None
    monthly_log_quota: int | None = None   # NULL = unlimited
    used_this_month: int = 0
    remaining: int | None = None           # NULL when unlimited
    usage_pct: int | None = None           # 0..100+, NULL when unlimited
    over_quota: bool = False
    credit_unit: str = "audit_event"
    credits_included: int | None = None
    credits_used: int = 0
    credits_remaining: int | None = None
    trial_ends_at: str | None = None
    trial_active: bool = False
    seat_limit: int | None = None
    active_seats: int = 0
    api_key_limit: int | None = None
    active_api_keys: int = 0
    ingestion_blocked: bool = False


    evaluation: EvaluationAccess | None = None


class UsageResponse(BaseModel):
    quota: UsageQuota
    days: list[UsageDay]


@router.get("/v1/invoices", response_model=list[InvoiceItem])
def list_invoices(
    org: Organization = Depends(resolve_org),
    db: Session = Depends(get_db),
    limit: int = Query(default=24, ge=1, le=100),
):
    """This org's payment history, newest first.

    Every processor, and payments taken outside one. A card payment arrives from
    the Paddle webhook; a payment invoiced directly arrives when a staff member
    activates the plan and records the reference it was paid against. An org that
    has never paid gets an empty list, which is the honest answer for it.
    """
    rows = db.execute(
        select(Invoice)
        .where(Invoice.org_id == org.id)
        .order_by(Invoice.created_at.desc())
        .limit(limit)
    ).scalars().all()
    return [
        InvoiceItem(
            id=str(i.id), provider=i.provider,
            reference=i.provider_ref or i.stripe_invoice_id,
            stripe_invoice_id=i.stripe_invoice_id,
            amount_cents=i.amount_cents, currency=i.currency, status=i.status,
            period_start=i.period_start.isoformat() if i.period_start else None,
            period_end=i.period_end.isoformat() if i.period_end else None,
            created_at=i.created_at.isoformat() if i.created_at else None,
        )
        for i in rows
    ]


@router.get("/v1/usage", response_model=UsageResponse)
def get_usage(
    org: Organization = Depends(resolve_org),
    db: Session = Depends(get_db),
    days: int = Query(default=30, ge=1, le=90),
):
    """Per-day usage straight from audit_logs, plus quota headroom against
    organizations.monthly_log_quota.

    This used to read the worker-maintained `usage_daily` rollup, which
    recomputes only a rolling 48-hour window (usage.py `_ROLLUP_SQL`). That is
    correct for the day it was designed around and wrong for everything else:
    any day older than ~2 days keeps whatever partial counts were true when the
    worker last touched it, so a 30- or 90-day chart understated real history —
    silently, and always downwards. `used_this_month` below already read
    audit_logs for exactly this reason, so the same endpoint was serving a
    correct quota number beside an understated chart.

    audit_logs is append-only and org-scoped, so aggregating it is the source of
    truth. The weekly digest reached the same conclusion independently
    (user_notifications.py `_WEEK_TOTALS_SQL`); this reuses that approach with
    the rollup's own expressions, so the numbers agree by construction."""
    # THE UTC DATE, NOT THE HOST'S (#30). `date.today()` is the process's local
    # date, and the month boundary below is built from it with tzinfo=UTC while
    # audit_logs.created_at is genuine UTC. East of UTC, from local midnight on
    # the 1st until the UTC day catches up, that boundary is in the FUTURE and
    # used_this_month reads 0 -- fails open, under-reporting. Latent in prod
    # only because the compose files set no TZ; live on every dev box, and one
    # `TZ=` away from production. usage.retention_cutoff fixed the same shape.
    today = datetime.now(timezone.utc).date()
    since = today - timedelta(days=days - 1)
    since_dt = datetime.combine(since, datetime.min.time(), tzinfo=timezone.utc)

    # #123 · PINNED TO UTC. date_trunc/::date on a timestamptz resolves in the
    # SESSION timezone, and nothing in this project pins it — so this bucketed
    # by the database server's local day. R3 fixed the same shape in usage.py;
    # this endpoint's own docstring says it reuses "the rollup's own expressions",
    # and it did not: the rollup pins UTC and this did not, so the window bound
    # below (built with tzinfo=timezone.utc) and the buckets disagreed by up to a
    # day. timezone('UTC', ts)::date IS the UTC calendar day — the idiom
    # admin_stats.py documents and admin_health/admin_security already use.
    day_col = cast(func.timezone("UTC", AuditLog.created_at), Date).label("day")
    rows = db.execute(
        select(
            day_col,
            func.count().label("logs_count"),
            func.coalesce(func.sum(AuditLog.token_count), 0).label("tokens_sum"),
            # L33 · #619 · D2 · the breach the Breach badge names (`logs.BADGE_BREACH`): a row the host blocked or
            # redacted is not one, whatever its verdict says (it counted any row with `policy_breach`)
            func.count().filter(BADGE_BREACH).label("breach_count"),
            func.count().filter(
                AuditLog.grading_status == "graded").label("graded_count"),
            func.count().filter(
                AuditLog.grading_status == "failed").label("failed_count"),
            func.count().filter(
                AuditLog.grading_status == "pending").label("pending_count"),
        )
        .where(AuditLog.org_id == org.id, AuditLog.created_at >= since_dt)
        .group_by(day_col)
        .order_by(day_col.asc())
    ).all()

    month_start = today.replace(day=1)
    month_start_dt = datetime.combine(month_start, datetime.min.time(), tzinfo=timezone.utc)
    used_this_month = db.execute(
        select(func.count()).select_from(AuditLog)
        .where(AuditLog.org_id == org.id, AuditLog.created_at >= month_start_dt)
    ).scalar_one()

    quota = org.monthly_log_quota
    used = int(used_this_month)
    now = datetime.now(timezone.utc)
    trial_active = bool(
        billing_state.is_free_tier(org)      # an unset tier is free (rework 1)
        and org.trial_ends_at is not None
        and now < org.trial_ends_at
    )
    # Same source of truth as the gate that actually rejects the write (D1), so
    # this widget can no longer say "capturing" while /v1/logs returns 402.
    capture_blocked = billing_state.capture_block(org, now)
    seat_limit = get_settings().seat_limit_for(org.plan_tier)
    api_key_limit = get_settings().api_key_limit_for(org.plan_tier)
    active_seats = db.execute(
        select(func.count()).select_from(User).where(
            User.org_id == org.id, User.disabled.is_(False))
    ).scalar_one()
    active_keys = db.execute(
        select(func.count()).select_from(ApiKey).where(
            ApiKey.org_id == org.id, ApiKey.status == "active")
    ).scalar_one()
    ingestion_blocked = bool(
        capture_blocked is not None
        or (quota is not None and used >= quota)
    )
    evaluation = None
    if org.evaluation_offer_id and org.evaluation_credit_limit is not None:
        active = not org.evaluation_ends_at or now < org.evaluation_ends_at
        credits_used = max(0, org.evaluation_credits_used)
        credits_remaining = (max(0, org.evaluation_credit_limit - credits_used)
                             if active else 0)
        evaluation = EvaluationAccess(
            active=active,
            capture_available=bool(active and credits_remaining > 0),
            expires_at=org.evaluation_ends_at.isoformat() if org.evaluation_ends_at else None,
            credits_total=org.evaluation_credit_limit,
            credits_used=credits_used,
            credits_remaining=credits_remaining,
        )
    return UsageResponse(
        quota=UsageQuota(
            plan_tier=org.plan_tier,
            monthly_log_quota=quota,
            used_this_month=used,
            remaining=None if quota is None else max(0, quota - used),
            usage_pct=None if not quota else round(used / quota * 100),
            over_quota=bool(quota is not None and used >= quota),
            credits_included=quota,
            credits_used=used,
            credits_remaining=None if quota is None else max(0, quota - used),
            trial_ends_at=org.trial_ends_at.isoformat() if org.trial_ends_at else None,
            trial_active=trial_active,
            seat_limit=seat_limit,
            active_seats=int(active_seats),
            api_key_limit=api_key_limit,
            active_api_keys=int(active_keys),
            ingestion_blocked=ingestion_blocked,
            evaluation=evaluation,
        ),
        days=[
            UsageDay(
                day=r.day.isoformat(), logs_count=r.logs_count,
                tokens_sum=int(r.tokens_sum),
                breach_count=r.breach_count, graded_count=r.graded_count,
                failed_count=r.failed_count, pending_count=r.pending_count,
            )
            for r in rows
        ],
    )


class DeleteWorkspaceRequest(BaseModel):
    confirm_name: str
    # #396 · the SECOND confirmation. Required only when the workspace holds a
    # subscription: the first confirm (the name) locks the workspace, this one
    # says "and cancel the subscription now". A client that sends only the
    # name gets a 409 naming the processor and asks again; a free workspace
    # never sees the question.
    confirm_cancel: bool = False


#: The 409 a client must answer with `confirm_cancel: true`. A code, not prose,
#: so the dashboard and the desktop branch on it rather than on wording.
SUBSCRIPTION_CANCEL_CONFIRMATION_REQUIRED = "subscription_cancel_confirm_required"
#: The 502 when the processor did not confirm. The workspace is NOT deleted.
SUBSCRIPTION_CANCEL_FAILED = "subscription_cancel_failed"


def _cancellation_sentence(cancelled: list[dict]) -> str:
    """One honest sentence per outcome: cancelled now, or found already
    cancelled at the processor (a missed webhook, a cancel made in its own
    dashboard) — which ends the subscription just the same."""
    if not cancelled:
        return "There was no subscription to cancel."
    parts = []
    for c in cancelled:
        name = c["processor"].capitalize()
        if c["result"] == billing_processor.RESULT_ALREADY_CANCELLED:
            parts.append(f"{name} reported the subscription already cancelled")
        else:
            parts.append(f"the {name} subscription was cancelled")
    sentence = " and ".join(parts)
    return sentence[0].upper() + sentence[1:] + "."


@router.post("/v1/account/delete", dependencies=[Depends(require_step_up_user)])
def delete_workspace(
    payload: DeleteWorkspaceRequest,
    request: Request,
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """Soft-delete the caller's workspace: set organizations.deleted_at. Every auth
    path then refuses the org (SDK key, new logins, existing sessions), reversibly
    (data retained) for `workspaces_purge_days` (30); then the worker's
    `usage.purge_deleted_workspaces` hard-purges every row and the avatar PNGs
    (#23). confirm_name must match the workspace name (accident guard);
    admin-only via require_role.

    #396 · a workspace that holds a subscription has it CANCELLED at the
    processor first (billing_processor), behind a second confirmation
    (`confirm_cancel`), and the cancel is recorded on the org
    (`subscription_status = "cancelled"`, an account_actions row) in the same
    transaction as the delete. A cancel the processor did not confirm leaves
    the workspace exactly as it was and answers 502 saying so. Afterwards every
    member is emailed — not from here: the route stages one org-wide
    `notifications` marker (kind `workspace_deleted`, `target_type`
    `email_pending`) and the worker's user-notifications sweep sends the
    emails and flips the marker (user_notifications.send_workspace_deleted_notices).
    The route's own in-memory queues would never reach the worker process.
    """
    org = db.get(Organization, admin.org_id)
    if org is None or org.deleted_at is not None:
        raise HTTPException(status_code=404, detail="workspace not found")
    if payload.confirm_name.strip() != org.name:
        raise HTTPException(status_code=400,
                            detail="confirm_name does not match the workspace name")
    held = billing_processor.held_subscriptions(org)
    if held and not payload.confirm_cancel:
        raise HTTPException(status_code=409, detail={
            "code": SUBSCRIPTION_CANCEL_CONFIRMATION_REQUIRED,
            "processors": [processor for processor, _ in held],
            "message": ("This workspace has a subscription with "
                        + " and ".join(p.capitalize() for p, _ in held)
                        + ". Deleting the workspace cancels it now, and a restored "
                        "workspace comes back without it. Send confirm_cancel: true "
                        "to cancel the subscription and delete the workspace."),
        })
    cancelled = []
    for processor, subscription_id in held:
        try:
            result = billing_processor.cancel_subscription(processor, subscription_id)
        except billing_processor.ProcessorError as exc:
            # Only THIS processor's work is undone: every earlier cancel was
            # committed with its own audit row the moment it succeeded (below),
            # so a two-processor org whose second cancel fails keeps the record
            # of the first and the message says what did happen. A retry
            # finds the first processor answering "already cancelled", which
            # counts as done, and carries on to the second.
            db.rollback()
            log.warning("workspace delete refused: %s cancel failed (%s)",
                        processor, exc.cause_type)
            done = " and ".join(c["processor"].capitalize() for c in cancelled)
            raise HTTPException(status_code=502, detail={
                "code": SUBSCRIPTION_CANCEL_FAILED,
                "processor": processor,
                "cancelled": cancelled,
                "message": ((f"The {done} subscription was cancelled, but the "
                             if cancelled else "The ")
                            + f"subscription could not be cancelled at "
                            f"{processor.capitalize()}, so the workspace was NOT "
                            "deleted"
                            + (". Nothing else changed." if cancelled
                               else ". Nothing changed.")
                            + " Try again, or write to support@foxyaudit.tech."),
            }) from None
        cancelled.append({"processor": processor, "subscription_id": subscription_id,
                          "result": result})
        account_audit.record_account_action(
            db, org_id=org.id, actor_email=admin.email,
            action="billing.subscription_cancel", target=subscription_id,
            detail={"processor": processor, "reason": "workspace_delete",
                    "result": result})
        db.commit()
    now = datetime.now(timezone.utc)
    if cancelled:
        org.subscription_status = billing_processor.CANCELLED
    org.deleted_at = now
    purge_days = get_settings().workspaces_purge_days
    account_audit.record_account_action(
        db, org_id=org.id, actor_email=admin.email, action="account.delete",
        target=org.name, detail={"subscriptions_cancelled": cancelled,
                                 "purge_after_days": purge_days})
    members = db.execute(
        select(User).where(User.org_id == org.id, User.disabled.is_(False))
    ).scalars().all()
    # The marker the worker's sweep reads. body is human prose, not JSON: a
    # restored workspace sees it in its own notification list. The title is
    # fixed text: `title` is String(200) and an email is up to 320, so the
    # actor's address rides in the body, which is unbounded — a long admin
    # address must not fail the commit after the processor already cancelled.
    db.add(Notification(
        org_id=org.id, user_id=None, kind="workspace_deleted", level="warning",
        title="Workspace deleted",
        body=(f"Deleted by {admin.email}. "
              + _cancellation_sentence(cancelled)
              + f" The data is kept for {purge_days} days and can be restored by "
              "support in that window; a restored workspace comes back unsubscribed."),
        target_type="email_pending", target_id=str(org.id),
    ))
    db.commit()
    request.session.clear()          # the admin's own session is now for a deleted org
    return {"status": "workspace_deleted", "org_id": str(org.id),
            "subscriptions_cancelled": cancelled,
            "purge_after_days": purge_days,
            "members_to_notify": len(members)}


@router.post("/v1/account/org-id", dependencies=[Depends(require_step_up_user)])
def reveal_org_id(user: User = Depends(require_user), db: Session = Depends(get_db)):
    """The workspace's organisation ID, behind an emailed step-up code (P3 §7.1).

    This is the ONLY place a session can learn its org id. `/v1/auth/me` — and
    login, MFA and the desktop handoff — deliberately no longer carry it. The
    old design shipped the id in the `me` payload and masked it in the DOM,
    which protected nothing: devtools showed it in two clicks. A reveal control
    over a value the browser already holds is decoration, and on a product that
    sells tamper-evidence a decorative security control is worse than none.

    A read, not a mutation, so it is POST purely because that is what
    `require_step_up_user` guards elsewhere in this file — and it is audited
    like the other step-up actions, because "who un-masked the workspace id,
    and when" is exactly the kind of question the account trail exists for."""
    account_audit.record_account_action(
        db, org_id=user.org_id, actor_email=user.email,
        action="account.org_id_reveal")
    db.commit()
    return {"org_id": str(user.org_id)}


class IpAllowlistRequest(BaseModel):
    allowlist: str = ""              # comma-separated IPs/CIDRs; empty clears the restriction


@router.post("/v1/account/ip-allowlist", dependencies=[Depends(require_step_up_user)])
def set_ip_allowlist(
    payload: IpAllowlistRequest,
    request: Request,
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """Set the org's DASHBOARD IP allow-list (admin-only). Refuses a non-empty
    list that wouldn't include the caller's own IP — a self-lockout guard."""
    entries = ip_allow.parse_allowlist(payload.allowlist)
    if entries and not ip_allow.ip_allowed(ip_allow.client_ip(request), entries):
        raise HTTPException(status_code=400,
                            detail="that allow-list would lock you out: include your current IP")
    org = db.get(Organization, admin.org_id)
    org.ip_allowlist = ", ".join(entries) if entries else None
    db.commit()
    return {"status": "ok", "ip_allowlist": org.ip_allowlist or ""}


@router.post("/v1/account/badge")
def mint_badge(
    request: Request,
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """Mint (or return the existing) public trust-badge token for this org — admin
    only. Embed the returned SVG URL anywhere via <img>. Aggregate status only, so
    the badge never exposes tenant data. (Phase 6 · 6C)"""
    org = db.get(Organization, admin.org_id)
    if org is None:
        raise HTTPException(status_code=404, detail="workspace not found")
    if not org.public_badge_token:
        org.public_badge_token = secrets.token_urlsafe(24)
        db.commit()
    return {"token": org.public_badge_token, "url": f"/v1/badge/{org.public_badge_token}.svg"}


@router.delete("/v1/account/badge", dependencies=[Depends(require_step_up_user)])
def revoke_badge(
    request: Request,
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """Revoke the org's public trust badge — the old token immediately 404s. (6C)"""
    org = db.get(Organization, admin.org_id)
    if org is not None and org.public_badge_token:
        org.public_badge_token = None
        db.commit()
    return {"status": "revoked"}


def _proof_link(org: Organization | None) -> dict:
    token = org.public_proof_token if org is not None else None
    return {"active": bool(token), "token": token, "url": f"/proof/{token}" if token else None,
            "json_url": f"/v1/proof/shared/{token}" if token else None}


@router.get("/v1/account/proof-link")
def read_proof_link(
    request: Request,
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """L55 · whether the workspace's Live proof share link is on, and its addresses. Admin only, as minting is."""
    return _proof_link(db.get(Organization, admin.org_id))


@router.post("/v1/account/proof-link")
def mint_proof_link(
    request: Request,
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """L55 · mint (or return the existing) Live proof share link: its own token, never the badge's
    (f5-live-proof.md, section 6.1, 1). The link shows the workspace's name and each check's result, time and
    `evidence_hash`, never the evidence (`routers/proof.py`)."""
    org = db.get(Organization, admin.org_id)
    if org is None:
        raise HTTPException(status_code=404, detail="workspace not found")
    if not org.public_proof_token:
        org.public_proof_token = secrets.token_urlsafe(24)
        db.commit()
    return _proof_link(org)


@router.delete("/v1/account/proof-link", dependencies=[Depends(require_step_up_user)])
def revoke_proof_link(
    request: Request,
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """L55 · revoke the share link, with step-up as the badge's revoke: the old address answers as an unknown one at
    once (the public answers are `no-store`). Minting again gives a new token."""
    org = db.get(Organization, admin.org_id)
    if org is not None and org.public_proof_token:
        org.public_proof_token = None
        db.commit()
    return {"status": "revoked"}


# ─────────────── account audit log (P2 · §D) ───────────────────────────────

class AccountActionItem(BaseModel):
    id: str
    actor_email: str | None = None
    action: str
    target: str | None = None
    detail: dict | None = None
    created_at: str | None = None


@router.get("/v1/account/audit", response_model=list[AccountActionItem])
def account_audit_log(
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
    limit: int = Query(default=100, ge=1, le=500),
):
    """The org's own account-action trail (key/policy/member/MFA changes),
    newest first — admin only, org-scoped by RLS."""
    rows = db.execute(
        select(AccountAction).where(AccountAction.org_id == admin.org_id)
        .order_by(AccountAction.created_at.desc()).limit(limit)
    ).scalars().all()
    return [AccountActionItem(
        id=str(a.id), actor_email=a.actor_email, action=a.action, target=a.target,
        detail=a.detail, created_at=a.created_at.isoformat() if a.created_at else None,
    ) for a in rows]


# ─────────────── full account / GDPR export (P2 · §H) ──────────────────────

#: Bundle section -> the table it is drawn from. `export_scope.included_tables`
#: is derived from THIS and from the sections actually built, so the manifest
#: and the contents cannot drift apart — which is the whole of #252. A count or
#: a list written in prose is a claim nobody rechecks; a list derived from the
#: bundle is one that cannot go stale silently.
EXPORT_SECTION_TABLES = {
    "organization": "organizations",
    "users": "users",
    "policy": "org_policies",
    "api_keys": "api_keys",
    "invoices": "invoices",
    "anchors": "chain_anchors",
    "ai_systems": "ai_systems",
    "account_actions": "account_actions",
    "ledger": "audit_logs",
    "login_events": "login_events",
    "notifications": "notifications",
    "webhook_subscriptions": "webhook_subscriptions",
    "sso_connections": "sso_connections",
    "usage_daily": "usage_daily",
    "export_jobs": "export_jobs",
    "payment_events": "payment_events",
    "stripe_events": "stripe_events",
    # A1 · INCLUDED RATHER THAN EXCLUDED, and there was no honest third option.
    # `test_every_org_scoped_table_is_either_exported_or_named_as_excluded`
    # forces the decision the moment a table gains an `org_id`, and none of the
    # exclusion reasons below is true of this one: it holds no credential, it is
    # not a duplicate of anything else in the bundle, and it grows one row per
    # ESCALATION rather than per interaction or per request, so it cannot move
    # the bundle's size. What it holds is the workspace's own governance record —
    # what its judge asked a person to look at and what that person decided —
    # which is data a subject would plainly recognise as theirs.
    "human_reviews": "human_reviews",
    # #361 · the new-device fingerprint. Per-user device hashes with first/last
    # seen for 12 months — the customer's own data, and (unlike login_events,
    # purged at 30 days) the only record of a device not used in the last month.
    # The review of the first cut found the exclusion reason false for exactly
    # those rows; exporting it is the honest default for a DSAR bundle.
    "known_devices": "known_devices",
    # #549 · this workspace's own record of accepting the Terms and the Privacy
    # Policy (versions, time, the page): plainly the subject's, one row per pair
    # of versions accepted.
    "terms_acceptances": "terms_acceptances",
    # L54 · Live proof's results for this workspace: each check, its result, when it ran and the evidence it judged
    # by (counts, seqs and times), with the hash over them. The workspace's own proof history, so it is the
    # subject's; the three platform checks carry no org_id and are not here.
    "proof_checks": "proof_checks",
    # L62 · Live proof's check 12 counts (per day: gradings handed to an AI judge, those holding a field outside the
    # allowed lists, enforcement rows never sent) and the purges' deletion receipts (per run: the kind, how many rows,
    # the period and when). The workspace's own proof history, numbers only, so it is the subject's.
    "judge_payload_daily": "judge_payload_daily",
    "deletion_receipts": "deletion_receipts",
    # L63 · Live proof's day digests: per UTC day, the roots and counts of the day's four lists and the digest over
    # them, with its publication (never its error text). Hashes and counts of the workspace's own proof history.
    "proof_digests": "proof_digests",
    # L66 · the Company profile's every version, with the hashes that chain them (`company_profile`'s recipe): what
    # the workspace declared about itself and its AI systems, and who saved each change. Plainly the subject's.
    "profile_versions": "profile_versions",
}

#: L63 · #670 (f5-live-proof.md, Amendment 14) · the account export carries this many days of Live proof results; the
#: rest (up to the 400 days kept) are in the evidence pack, which `export_scope.proof_checks_note` names.
EXPORT_PROOF_DAYS = 30
PROOF_CHECKS_NOTE = (
    f"proof_checks holds this workspace's Live proof results of the last {EXPORT_PROOF_DAYS} days, each recomputable "
    "from its fields. Older results, up to the 400 days kept, are in the evidence pack, a workspace admin's download "
    "from the Proof page (GET /v1/proof/evidence-pack), with each day's sealed digest and the verifier that checks "
    "them. judge_payload_daily and deletion_receipts are whole.")

#: Every org-scoped table this bundle does NOT carry, with the reason, IN THE
#: BUNDLE. An honest bundle beats a complete-looking one: a DSAR answered with a
#: file that asserts completeness while silently omitting a category is a false
#: statement in a compliance product, and that is exactly what #252 was.
#:
#: ⚠ THE FIRST THREE ARE THE REASON THE OBVIOUS RULE IS WRONG. "Anything with an
#: org_id belongs in the export" would mandate serialising a session token hash,
#: a step-up code hash and a hand-off token hash — a direct violation of this
#: repo's hard rule. They are excluded because they hold a credential, not
#: because they were overlooked.
EXPORT_EXCLUSIONS = {
    # (b) auth plumbing / credentials — MUST NOT be exported.
    "user_sessions": (
        "Auth plumbing. This table exists to hold a live session credential, "
        "which is stored only as a one-way hash and is never serialised "
        "anywhere. The sign-in activity it would otherwise describe is "
        "exported in full under login_events."),
    "verification_codes": (
        "Auth plumbing. One-time emailed codes (for a step-up, a key "
        "regeneration or turning on two-factor), stored only as a one-way "
        "hash, consumed within minutes and never readable even by us."),
    "auth_handoff_tokens": (
        "Auth plumbing. Single-use, short-lived tokens that hand a browser "
        "session to the desktop app, stored only as a one-way hash."),
    # (c) org-scoped, but not data about the subject.
    # ⚠ THIS REASON WAS TRUE OF ONE ROW SHAPE AND THE TABLE NOW HOLDS TWO. It
    # read "one row per graded interaction … adds nothing you do not have", which
    # A1 made FALSE the moment `human_review_resolved` started landing here: that
    # row is not a projection of any ledger column, and nothing else in the bundle
    # carried it. A stale exclusion reason is the #252 defect exactly — a
    # completeness claim that stopped describing what it excludes — so the second
    # shape is exported under `human_reviews` and this sentence now names both.
    "audit_events": (
        "Duplicate of data already in this bundle, in both of the shapes it "
        "holds. Its `verdict` rows are an append-only projection of the same "
        "grading verdict carried on every ledger row as gemini_verdict, one per "
        "graded interaction, and exporting them would roughly double the largest "
        "section and add nothing you do not have. Its `human_review_resolved` "
        "rows are one per resolved escalation and are NOT a projection of any "
        "ledger column, so they are carried in full under human_reviews "
        "instead: the resolution, who made it and when, the judge's reason for "
        "escalating, and that event's own event_hash."),
    "traffic_events": (
        "Server access log, written for platform operations, abuse detection "
        "and incident response across all three sites. It DOES record which "
        "signed-in user made a request and which page they asked for, so it is "
        "excluded on volume and purpose rather than because it is anonymous: "
        "it grows per HTTP request rather than per interaction, and it is an "
        "operations record rather than part of your audit evidence. IP address "
        "and user agent are stored only as irreversible hashes, and no request "
        "bodies, headers, query strings or secrets are kept. If you want your "
        "own entries from it, ask us."),
    "org_sequences": (
        "Internal bookkeeping: a single row holding the next chain sequence "
        "number for this workspace, already implied by the ledger's last seq."),
    # L54 · Live proof's checkpoints.
    "chain_checkpoints": (
        "Internal bookkeeping for verification: each row says the proof job "
        "recomputed this workspace's chain up to a sequence number and found "
        "the chain hash the ledger already holds there, so a request can verify "
        "from that point. The sequence numbers and hashes are in the ledger "
        "section; the results of those recomputes are exported under "
        "proof_checks."),
    # S1 (cutover-security) · the refused old-app sign-ins are the subject's data and are exported, one row per
    # address a day with its count, under login_events; this row only drives the notice and the once-a-day email.
    "handoff_refusals": (
        "Internal bookkeeping for one dashboard notice: a single row counting "
        "the sign-ins with your SDK key from an old desktop app that were "
        "refused since an admin last dismissed the notice, the time of the "
        "latest, and when the day's emails were staged to be sent. The refused "
        "sign-ins themselves are exported under login_events, one row per "
        "address a day, with the number of tries it stands for; the emails "
        "are exported under notifications."),
    "evaluation_redemptions": (
        "Platform issuance and anti-abuse record for evaluation offers, "
        "keyed by a hashed email so one address cannot redeem twice. The "
        "customer-facing result of a redemption is the plan_tier and "
        "subscription_status already carried under organization."),
    # Named although it carries no org_id at all, because a reader will ask.
    "consent_events": (
        "Not workspace data. Cookie-consent decisions from the public "
        "marketing site carry no org_id, user_id or email (only a hashed IP "
        "and user agent), so they cannot be attributed to this workspace or to "
        "anyone in it."),
}

#: Sections that carry a row but deliberately withhold one column, and why.
#: `api_keys` set this precedent long before #252: a table can hold a secret and
#: still be exported, provided the secret is the part left out. That is what
#: keeps `sso_connections` and `webhook_subscriptions` in the bundle rather than
#: in the exclusions above — the table is customer configuration, and only the
#: credential column is withheld.
EXPORT_WITHHELD_FIELDS = {
    # section: (the columns actually held back, what to TELL the reader, why)
    #
    # ⚠ THE COLUMN NAMES STAY HERE AND NEVER REACH THE BUNDLE. `test_keys.py`'s
    # #249 guard scans the whole response for hash-column tokens, and its value
    # is precisely that it is blunt: it catches the next person who emits one,
    # whatever section they emit it from. Printing `key_hash` in a manifest
    # would leak nothing and would blind that guard, which is a bad trade for a
    # word a customer does not need. So the bundle says "the API key itself"
    # and the structural test reads the tuple below.
    #
    # The first two predate #252 and were always correct — they are named here
    # because the manifest is only honest if it lists every credential column
    # held back, not just the ones this phase happened to touch.
    "organization": (("api_key_hash",),
                     "the workspace's legacy API key",
                     "Stored only as a one-way hash; the key itself was shown "
                     "once, at creation."),
    "users": (("password_hash", "mfa_code_hash", "mfa_challenge_hash", "reset_token_hash"),
              "passwords, multi-factor codes and the sign-in challenges issued with them, and password-reset tokens",
              "Stored only as one-way hashes and never serialised anywhere."),
    # ⚠ `policy` was missing entirely until #252b, while `org_policies` holds
    # Fernet-encrypted BYOK provider keys. `grep -c key_enc` over this file
    # returned 0: the bundle withheld them correctly and said so nowhere, which
    # is the same false claim as omitting a table, one layer down.
    #
    # ⚠ AND THIS TUPLE IS EDITED IN THE SAME COMMIT AS THE COLUMN. There were two
    # keys until 0071 added `qwen_key_enc`; EXPORT_STATEMENT below claims that
    # every credential this workspace holds is named here, so a `*_key_enc`
    # column that lands without its name makes a PUBLISHED sentence false at the
    # moment the migration runs — not at the moment someone notices. The
    # structural guard is `test_every_credential_we_hold_is_named_in_the_manifest`,
    # which walks the model registry for the `_key_enc` pattern.
    "policy": (("gemini_key_enc", "openai_key_enc", "qwen_key_enc"),
               "the AI-provider keys you brought to this workspace",
               "Held encrypted at rest with a key this service never returns, "
               "and never decrypted outside the grading path."),
    # #417 · `pepper_id` rides with `key_hash`: which server pepper made the
    # hash. It is not a credential, so the words below do not change; it is
    # server plumbing that never leaves, and naming it here is what holds the
    # structural guards to that.
    "api_keys": (("key_hash", "pepper_id"),
                 "the API key itself",
                 "Stored only as a one-way hash and shown exactly once, at "
                 "creation."),
    # #419 · the ciphertext columns, and the display prefix with the signing key
    # it is cut from. The words do not change: it is the same credential, held
    # encrypted (#423 · 0094 dropped the plaintext columns these named beside).
    "sso_connections": (("client_secret_key_enc",),
                        "your identity provider's client secret",
                        "A live credential."),
    "webhook_subscriptions": (("signing_key_enc", "secret_prefix"),
                              "the signing key for deliveries to your endpoint",
                              "A live credential."),
    "payment_events": (("payload",),
                       "the raw webhook body as the payment provider sent it",
                       "It is their record in their own shape, it may gain "
                       "fields at their discretion, and they are a separate "
                       "controller you can ask directly. What we hold about "
                       "your billing is exported under invoices and "
                       "organization."),
    "stripe_events": (("payload",),
                      "the raw webhook body as the payment provider sent it",
                      "See payment_events."),
    # #439 · not a credential, but held back the way `key_hash` is: a keyed
    # pseudonym of the address and of the user agent, which only the server's
    # pepper can relate to anything. What they stand for is exported instead.
    "login_events": (("ip_hash", "ua_hash"),
                     "the keyed pseudonyms of each sign-in's network address and browser",
                     "One-way values computed with a server secret, meaningless outside "
                     "this service; the network class and the browser family they stand "
                     "for are in this section."),
}

#: ⚠ THIS SENTENCE IS THE LEGAL EXPOSURE, NOT THE ROW COUNT. It is deliberately
#: a claim about the LISTS rather than about completeness, because the lists are
#: derived from the model registry and checked by
#: `test_every_org_scoped_table_is_either_exported_or_named_as_excluded`.
#: Two earlier wordings were false the moment they were written.
EXPORT_STATEMENT = (
    "This is the data Foxy Audit holds for this workspace that you would "
    "recognise as your own, summarised one section per table, not a dump of "
    "every database column. Two things about it are exact rather than "
    "editorial, and a test fails if either drifts: every table we operate that "
    "carries an org_id is named in exactly one of included_tables or "
    "excluded_tables below, each exclusion with its reason; and every "
    "credential we hold for this workspace is named in withheld_fields, with "
    "what it is and why it cannot be sent. If you need a field you do not see "
    "here, ask us and we will tell you whether we hold it. Two sections are "
    "bounded. The ledger carries at most the number of rows named in "
    "page.max_rows_per_page at the top of this file. That block states which "
    "seq range the rows cover and whether more remain past them; when more "
    "do, page.note names the export that will hand you the rest. And "
    "proof_checks carries the last 30 days of Live proof results; "
    "proof_checks_note names the download that holds the older ones."
)


def _digest_export(d: ProofDigest) -> dict:
    """L63 · one day digest as the evidence pack shows it (`evidence_pack._publication`): never the publication's
    error text."""
    from ..evidence_pack import _publication
    from ..proof_digest import stored_roots
    roots, counts = stored_roots(d)
    return {"day": d.day.isoformat(), "prev": d.prev, "digest": d.digest, "roots": roots, "counts": counts,
            "made_at": shown_time(d.made_at), "publication": _publication(d)}


def _export_scope(bundle_sections, ledger_page=None) -> dict:
    """The manifest, derived from the sections actually built.

    ⚠ #271: `ledger_complete` is derived from the page block the ledger section
    was actually built with, never written separately. The manifest is where a
    reader looks to find out what this bundle claims, so a bounded ledger has to
    say so HERE as well as in `page` — a completeness manifest that omits the one
    section that can stop short is the #252 defect wearing the #252 fix.
    """
    return {
        "statement": EXPORT_STATEMENT,
        "ledger_complete": None if ledger_page is None else ledger_page["complete"],
        "ledger_note": None if ledger_page is None else ledger_page["note"],
        # L63 · #670: the second bounded section, said here as the ledger's is (#271)
        "proof_checks_days": EXPORT_PROOF_DAYS,
        "proof_checks_note": PROOF_CHECKS_NOTE,
        "included_tables": sorted(
            EXPORT_SECTION_TABLES[s] for s in bundle_sections
            if s in EXPORT_SECTION_TABLES),
        "excluded_tables": [{"table": t, "reason": r}
                            for t, r in sorted(EXPORT_EXCLUSIONS.items())],
        # `held_back` is prose on purpose — see EXPORT_WITHHELD_FIELDS.
        "withheld_fields": [{"section": s, "held_back": what, "reason": why}
                            for s, (_cols, what, why) in sorted(
                                EXPORT_WITHHELD_FIELDS.items())],
    }


@router.get("/v1/account/export")
def account_export(
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """Self-serve, machine-readable export of the workspace data a customer would
    recognise as their own: org profile, users, policy, API-key metadata (never
    the secret), invoices, anchors, declared AI systems, the account-action
    trail, the full hash-chain ledger, and — since #252 — sign-in history,
    in-app notifications, outbound webhook and SSO configuration (never their
    credentials), the daily usage rollup, the export history, and billing-event
    metadata (never the provider's raw payload). Admin only. Content-blind: the
    ledger carries only hashes, bounded labels, counts and timestamps, never
    prompt or response text.

    ⚠ AND SINCE #269 THE LEDGER IS ACTUALLY VERIFIABLE, WHICH IT WAS NOT.
    `verifier/foxy_verify.py` recomputes each chain hash over seventeen inputs.
    This bundle carried nine columns and no top-level `org_id`, so pointing the
    verifier at the file a customer had just been handed recomputed NOTHING —
    and, because the verifier read `data.get("logs", [])` and this section is
    named `ledger`, it printed `[OK] chain intact` over zero rows. Two halves,
    both fixed: the verifier now REFUSES a file it cannot read (exit 2, never
    `[OK]`) and reads `ledger` as well as `logs`; this section is now the same
    `_export_row` projection `GET /v1/logs/export` ships, plus `org_id` and the
    `anchor` receipt at the top level. A rename alone would have turned a silent
    pass into a loud failure — better, and still not verification.

    ⚠ THAT LIST IS THE CLAIM, AND IT IS NOT "EVERYTHING". IT USED TO SAY SO.
    Two earlier wordings were false: "everything this workspace holds", and then
    the stronger "anything added to this workspace's schema belongs here". The
    second was wrong to WANT, not merely inaccurate — four of the tables it
    reached hold values a hard rule forbids serialising
    (`user_sessions.token_hash`, `verification_codes.code_hash`,
    `auth_handoff_tokens.token_hash`, `sso_connections.client_secret`), and a
    fifth found while closing #252 does too (`webhook_subscriptions.secret`).
    A rule that mandates exporting a session token hash is not a rule worth
    keeping.

    ⚠ SO THE CLAIM IS ABOUT TABLES AND CREDENTIALS, NOT ABOUT COLUMNS. `#252`
    closes by classifying all 23 org-scoped tables rather than by exporting
    them: 16 are here, and the 7 that are not are named in
    `export_scope.excluded_tables` IN THE BUNDLE, each with its reason.

    ⚠ AND #252b HAD TO NARROW IT AGAIN, BECAUSE THE FIRST VERSION SAID "nothing
    is left out that is not named here" AND THAT WAS FALSE. Measured per
    section — model columns minus emitted minus declared-withheld — the bundle
    drops 101 columns nobody names. Most are surrogate keys and internal
    plumbing (`id`, `org_id`, `grading_attempts`, `paddle_customer_id`), but two
    were not: `users.full_name`, the data subject's OWN NAME, and
    `org_policies.gemini_key_enc` / `openai_key_enc`, two Fernet-encrypted BYOK
    keys withheld correctly and named nowhere — `grep -c key_enc` over this file
    returned 0. Naming all 101 would bury the four that matter under 97 rows of
    `id` and serve no data subject, so the fields that a DSAR needs were added
    instead and `EXPORT_STATEMENT` now claims only what the lists back: table
    completeness and credential completeness, both test-enforced, plus an
    explicit route for a subject who wants a column it does not carry.

    `included_tables` is derived from the sections actually built. One test
    walks the model registry to assert every org-scoped table is named in
    exactly one of included_tables or excluded_tables; its twin walks the same
    registry for the credential half. A list written in prose is a claim nobody
    rechecks; neither of these can go stale without a test going red.

    ⚠ THE FORWARD RULE, CORRECTLY SCOPED — it stays, because it is what exposed
    the gap. A table added FROM HERE that holds data the customer would
    recognise as their own, and that is not auth plumbing and not a secret,
    belongs in this bundle. Everything else belongs in `EXPORT_EXCLUSIONS` with
    a reason. `ai_systems` and `account_actions` were both added under it: the
    first holds `owner_email`, personal data about someone who need not be a
    `User` row at all, so the users section did not cover them; the second is
    the workspace's own record of who changed what.

    ⚠ EVERY SECTION IS AN EXPLICIT FIELD LIST, AND THAT IS THE SAFETY PROPERTY,
    not a style. A generic "serialise every column" helper would have shipped
    `token_hash` the day someone pointed it at `user_sessions`, and would ship
    the next secret column automatically. Adding a field here is a decision
    somebody makes; it is never a default.

    ⚠ #271 — THE LEDGER IS BOUNDED NOW, AND THE PARAGRAPH BELOW USED TO ARGUE IT
    SHOULD NOT BE. That argument was right about the danger and wrong about the
    only two options: it read "bound it" as "truncate it", and a silent
    truncation inside a completeness claim really would have been worse than the
    OOM. There is a third option and it is what shipped — bound the section AND
    state the bound in the file, in `page` at the top level (the same projection
    `GET /v1/logs/export` ships, from `logs._page_export`), in
    `export_scope.ledger_complete`, and in EXPORT_STATEMENT. `_export_row` was
    also measured again through THIS endpoint and costs 1450.3 B a row, not the
    670 B recorded below: the figure predates #269 making this section the full
    projection, so the exposure was more than twice what the paragraph claimed.

    ⚠ WHAT WAS NOT BOUNDED, AND WHY IT WAS ARGUED FOR — MEASURED THROUGH THIS
    ENDPOINT, NOT ESTIMATED. An empty bundle is 6.2 kB and a `ledger` row cost
    670 B when this was written. At the Max plan's 250,000 interactions a month,
    one year of ledger is 3,000,000 rows and about 2.0 GB, built in memory and
    returned in a single response. That is a PRE-EXISTING property of this
    endpoint which #252 does not change and does not paper over: a DSAR that
    OOMs the API is worse than one that is incomplete, and the ledger — not
    anything added here — is where that risk lives. It is filed rather than
    fixed in this phase because bounding it means paging or a job, which is a
    different endpoint, and because truncating it silently would put back the
    exact false claim #252 was.

    Against that, the sections added here cost 264 B (login_events), 341 B
    (notifications) and 256 B (usage_daily) a row, and on a deliberately
    pessimistic model — 50 seats, 500 sign-ins each, twelve breaches a day
    fanned out to every seat — come to 81 MB, about 4% of that ledger. None of
    them changes the order of magnitude. The two that WOULD are excluded above:
    `audit_events` is one row per graded interaction and would add ~970 MB of
    the same verdict this bundle already carries under `gemini_verdict`, and
    `traffic_events` grows per HTTP request rather than per interaction. A
    truncated section inside a completeness claim is the defect this docstring
    exists to prevent, so the ledger's LIMIT is declared in the bundle and
    nothing else here carries one.

    `account_actions.detail` is exported whole because every writer records THAT
    a secret changed and never the secret (`routers/policies.py` says so at the
    one call site that touches keys); if that ever stops being true, this is the
    second place it leaks.
    """
    org = db.get(Organization, admin.org_id)
    users = db.execute(select(User).where(User.org_id == admin.org_id)).scalars().all()
    policy = db.get(OrgPolicy, admin.org_id)
    keys = db.execute(select(ApiKey).where(ApiKey.org_id == admin.org_id)).scalars().all()
    invoices = db.execute(select(Invoice).where(Invoice.org_id == admin.org_id)).scalars().all()
    anchors = db.execute(select(ChainAnchor).where(ChainAnchor.org_id == admin.org_id)).scalars().all()
    systems = db.execute(
        select(AiSystem).where(AiSystem.org_id == admin.org_id)
        .order_by(AiSystem.created_at.asc())
    ).scalars().all()
    # ⚠ No LIMIT, and that is a decision. `GET /v1/account/audit` caps at 500
    # because it renders a page; this is an export, and a truncated audit trail
    # inside a completeness claim is the defect this docstring exists to
    # prevent. It is also not the size risk here: this table gains a row per
    # account mutation while `audit_logs` below gains one per interaction and is
    # already exported unbounded, so it is smaller by orders of magnitude on any
    # workspace where either is large. The whole bundle being built in memory is
    # a pre-existing property of this endpoint that account_actions does not
    # meaningfully change.
    # L67, #725 (b): read with the Company profile's versions in one statement,
    # so a save committing during the export is wholly in the file or wholly
    # out, and the chain the file carries recomputes.
    actions, profile_versions = company_profile.export_reads(db, admin.org_id)
    # One row per escalation the agentic judge raised — orders of magnitude
    # smaller than `account_actions` above, which is itself unbounded here for
    # the reason stated there.
    #
    # Joined to the ledger for `seq` rather than looked up against the `logs`
    # list below: that list is BOUNDED at EXPORT_PAGE_MAX, so a review pointing
    # past the ledger page would have silently exported a null sequence — an
    # escalation the bundle could not tie to an interaction.
    #
    # ⚠ AND IT CARRIES THE RESOLUTION EVENT'S `event_hash`. That digest is the ONLY
    # part of a `human_review_resolved` row not otherwise in this bundle, and
    # `EXPORT_EXCLUSIONS["audit_events"]` above now states that the row is carried
    # here in full. Dropping it would make that sentence false, in the file whose
    # whole subject is what it does and does not contain. Null while a review is
    # still pending — there is no event to hash yet.
    #
    # ⚠ A CORRELATED SCALAR SUBQUERY, NOT A LEFT JOIN, AND THE SHAPE IS THE POINT.
    # A join assumes at most one `human_review_resolved` per `audit_log_id`. Since
    # 0093 (#524) the schema enforces that, with a PARTIAL unique index: it cannot
    # be a blanket one, because the retry path legitimately appends a second
    # `verdict` event for the same row. Under a join a duplicate would fan ONE
    # review into TWO entries here: two apparent governance decisions about one
    # determination, inside the artefact whose subject is completeness. The index
    # and `resolve_review`'s row lock stop the duplicate being WRITTEN; this shape
    # still stops one from being AMPLIFIED, should a database predate 0093.
    #
    # ⚠ AND `ORDER BY created_at LIMIT 1` IS ONLY A DETERMINISM TIEBREAK. It does
    # NOT pick "the first decision", and an earlier version of this comment said
    # it did. `audit_events.created_at` is `server_default=func.now()`, which
    # Postgres evaluates as TRANSACTION START time — so in the one scenario that
    # could produce a duplicate, two overlapping resolves, the row with the
    # earliest `created_at` belongs to the transaction that STARTED first, which
    # is the one that would have lost and been overwritten. There is no column
    # here that can express write order: no sequence, no commit timestamp. So this
    # ORDER BY buys a stable answer across repeated exports and nothing more,
    # which is all it needs to buy, BECAUSE the duplicate cannot occur: 0093's
    # index is the guarantee (asked for in foxy-extras/done/alibaba-pakistan-agentic.md,
    # §4.6(d)), the lock makes a second resolve answer with the standing
    # decision, and this is defence in depth.
    _resolution_hash = (
        select(AuditEvent.event_hash)
        .where(AuditEvent.org_id == admin.org_id,
               AuditEvent.audit_log_id == HumanReview.audit_log_id,
               AuditEvent.event_type == "human_review_resolved")
        .order_by(AuditEvent.created_at.asc())
        .limit(1)
        .scalar_subquery())
    reviews = db.execute(
        select(HumanReview, AuditLog.seq, _resolution_hash)
        .join(AuditLog, AuditLog.id == HumanReview.audit_log_id)
        .where(HumanReview.org_id == admin.org_id, AuditLog.org_id == admin.org_id)
        .order_by(HumanReview.created_at.asc())
    ).all()
    # ⚠ #271 — THE ONE SECTION THAT COULD OOM THIS ENDPOINT IS BOUNDED NOW.
    # A `ledger` row costs 1450.3 B measured through this endpoint, so a Max-plan
    # year (3,000,000 rows) was ~4.4 GB built in memory here. `limit + 1` detects
    # that more remain without a second COUNT, and the extra row is discarded
    # rather than served.
    logs = db.execute(
        select(AuditLog).where(AuditLog.org_id == admin.org_id)
        .order_by(AuditLog.seq.asc()).limit(EXPORT_PAGE_MAX + 1)
    ).scalars().all()
    ledger_has_more = len(logs) > EXPORT_PAGE_MAX
    logs = logs[:EXPORT_PAGE_MAX]
    # The SAME page projection `GET /v1/logs/export` ships, for the same reason
    # both call `_export_row` (#269): one statement of how complete a file is,
    # written once, so the two artefacts cannot disagree about the same rows.
    # This bundle is never itself paged — it is a DSAR answer, not a cursor — so
    # the continuation it names is the log export, which is.
    ledger_page = _page_export(
        logs, _prev_chain_hash(db, admin.org_id, logs[0].seq if logs else None),
        ledger_has_more,
        (f"/v1/logs/export?format=json&after_seq={logs[-1].seq}"
         if ledger_has_more else None))
    # ⚠ EVERY ONE OF THESE CARRIES ITS OWN `org_id` FILTER, AND RLS IS NOT THE
    # REASON THEY ARE SAFE. THREE of them — login_events, payment_events,
    # stripe_events — are posture C in the Database note: `org_id` is NULLABLE,
    # which structurally rules RLS out, so the clause below is the ONLY tenant
    # isolation on those rows. The rest are posture A, where a dropped clause
    # would be invisible to a behavioural cross-tenant test because
    # `auth._scope_org` has already confined the role. Both cases are asserted
    # at the SOURCE by
    # `test_the_export_filters_by_org_itself_and_does_not_lean_on_rls`.
    logins = db.execute(
        select(LoginEvent).where(LoginEvent.org_id == admin.org_id)
        .order_by(LoginEvent.created_at.asc())
    ).scalars().all()
    devices = db.execute(
        select(KnownDevice, User.email).join(User, User.id == KnownDevice.user_id)
        .where(KnownDevice.org_id == admin.org_id)
        .order_by(KnownDevice.first_seen.asc())
    ).all()
    notes = db.execute(
        select(Notification).where(Notification.org_id == admin.org_id)
        .order_by(Notification.created_at.asc())
    ).scalars().all()
    accepted = db.execute(
        select(TermsAcceptance).where(TermsAcceptance.org_id == admin.org_id)
        .order_by(TermsAcceptance.accepted_at.asc())
    ).scalars().all()
    # L63 · #670: the last EXPORT_PROOF_DAYS days of results (a full 400 days was ~86,400 rows and 46 MB in memory);
    # the evidence pack holds the rest, and export_scope.proof_checks_note says so
    proofs = db.execute(
        select(ProofCheck).where(ProofCheck.org_id == admin.org_id,
                                 ProofCheck.ran_at >= datetime.now(timezone.utc) - timedelta(days=EXPORT_PROOF_DAYS))
        .order_by(ProofCheck.ran_at.asc(), ProofCheck.check_name.asc())
    ).scalars().all()
    digests = db.execute(
        select(ProofDigest).where(ProofDigest.org_id == admin.org_id).order_by(ProofDigest.day.asc())
    ).scalars().all()
    judge_counts = db.execute(
        select(JudgePayloadDaily).where(JudgePayloadDaily.org_id == admin.org_id)
        .order_by(JudgePayloadDaily.day.asc())
    ).scalars().all()
    receipts = db.execute(
        select(DeletionReceipt).where(DeletionReceipt.org_id == admin.org_id)
        .order_by(DeletionReceipt.day.asc(), DeletionReceipt.kind.asc())
    ).scalars().all()
    hooks = db.execute(
        select(WebhookSubscription)
        .where(WebhookSubscription.org_id == admin.org_id)
        .order_by(WebhookSubscription.created_at.asc())
    ).scalars().all()
    sso = db.execute(
        select(SsoConnection).where(SsoConnection.org_id == admin.org_id)
        .order_by(SsoConnection.created_at.asc())
    ).scalars().all()
    usage = db.execute(
        select(UsageDaily).where(UsageDaily.org_id == admin.org_id)
        .order_by(UsageDaily.day.asc())
    ).scalars().all()
    jobs = db.execute(
        select(ExportJob).where(ExportJob.org_id == admin.org_id)
        .order_by(ExportJob.created_at.asc())
    ).scalars().all()
    payments = db.execute(
        select(PaymentEvent).where(PaymentEvent.org_id == admin.org_id)
        .order_by(PaymentEvent.received_at.asc())
    ).scalars().all()
    stripes = db.execute(
        select(StripeEvent).where(StripeEvent.org_id == admin.org_id)
        .order_by(StripeEvent.received_at.asc())
    ).scalars().all()

    def _iso(v):
        return v.isoformat() if v else None

    def _login_row(e) -> dict:
        """#439 · one sign-in, as the export shows it: the class and the family under the
        old `ip` / `user_agent` keys and by name — never the plain values, never the hashes."""
        ip_cls, family = login_history.coarse_view(e)
        return {"email": e.email, "ip": ip_cls, "user_agent": family, "ip_class": ip_cls,
                "ua_family": family, "success": e.success, "created_at": _iso(e.created_at),
                "attempts": e.attempts or 1, "last_attempt_at": _iso(e.last_attempt_at)}

    bundle = {
        "organization": {
            "id": str(org.id), "name": org.name, "plan_tier": org.plan_tier,
            "subscription_status": org.subscription_status,
            "contact_email": org.contact_email,
            "monthly_log_quota": org.monthly_log_quota,
            "created_at": _iso(org.created_at),
            # Added at #252b. Account state and the payment method summary are
            # things a workspace would recognise as facts about itself, and
            # `ip_allowlist` is customer-CONFIGURED — it is their rule, and the
            # forward rule above says so. Provider identifiers
            # (paddle/stripe ids, the badge token) stay out: those are handles
            # into someone else's system, not facts about this workspace.
            "approval_status": org.approval_status,
            "trial_ends_at": _iso(org.trial_ends_at),
            "suspended": org.suspended,
            "suspended_reason": org.suspended_reason,
            "deleted_at": _iso(org.deleted_at),
            "ip_allowlist": org.ip_allowlist,
            "card_on_file": org.card_on_file,
            "card_brand": org.card_brand,
            "card_last4": org.card_last4,
            # L49 (migration 0095) · when the subscription is scheduled to end: account state the workspace set
            # itself by cancelling, so it is theirs to see (Amendment 2).
            "subscription_cancel_at": _iso(org.subscription_cancel_at),
        } if org else None,
        # ⚠ `full_name` WAS MISSING UNTIL #252b, AND IT IS THE DATA SUBJECT'S OWN
        # NAME. `PUT /v1/account/profile` lets them set it; the bundle then did
        # not give it back. A subject-access request that omits the subject's
        # name is the defect #252 is about, at its smallest and worst.
        "users": [{"email": u.email, "full_name": u.full_name, "role": u.role,
                   "disabled": u.disabled, "mfa_enabled": u.mfa_enabled,
                   # L66 · the stored per-member grant (an admin holds the edit right by role whatever it says)
                   "profile_editor": u.profile_editor,
                   "created_at": _iso(u.created_at)} for u in users],
        "policy": {
            "pii_detection": policy.pii_detection, "prompt_injection": policy.prompt_injection,
            "regulated_data_mode": policy.regulated_data_mode,
            "max_token_threshold": policy.max_token_threshold,
            "enforcement_mode": policy.enforcement_mode,
            "notify_on_breach": policy.notify_on_breach,
            # Added at #252b: the rest of what the workspace CONFIGURED. The
            # notify addresses are personal data in their own right, and the
            # judge settings are the customer's choice about who grades their
            # evidence. The `*_key_enc` columns — three of them since 0071 added
            # Qwen — are withheld and SAID to be, in export_scope. The count is
            # not written down here on purpose: it was "two" until a migration
            # made that false, and a number in a comment beside a list is a
            # second place for the same fact to go stale.
            "confidence_threshold": policy.confidence_threshold,
            "notify_email": policy.notify_email,
            "notify_webhook_url": policy.notify_webhook_url,
            "judge_provider": policy.judge_provider,
            "judge_key_mode": policy.judge_key_mode,
            "sdk_enforcement": policy.sdk_enforcement,
            # L85 (F7 Amendment 59, D7) · "Treat every one as serious", configured for the Inspector.
            "inspector_all_serious": policy.inspector_all_serious,
        } if policy else None,
        "api_keys": [{"name": k.name, "key_prefix": k.key_prefix, "status": k.status,
                      "created_at": _iso(k.created_at), "last_used_at": _iso(k.last_used_at),
                      "expires_at": _iso(k.expires_at)} for k in keys],
        "invoices": [{"stripe_invoice_id": i.stripe_invoice_id, "amount_cents": i.amount_cents,
                      "currency": i.currency, "status": i.status,
                      "created_at": _iso(i.created_at)} for i in invoices],
        "anchors": [{"root_hash": a.root_hash, "last_seq": a.last_seq, "chain": a.chain,
                     "tx_hash": a.tx_hash, "status": a.status,
                     "anchored_at": _iso(a.anchored_at)} for a in anchors],
        # The WHOLE declaration, retired rows included. A subject-access request
        # over this workspace should see what was declared about whom, and a
        # retired system is precisely the one someone has stopped thinking about
        # — it still names an owner and still describes what ran. Every field is
        # customer-declared: nothing here is Foxy's opinion, and nothing here can
        # hold prompt or response content.
        "ai_systems": [{"id": str(s.id), "name": s.name, "owner_email": s.owner_email,
                        "purpose": s.purpose, "provider": s.provider,
                        "model_name": s.model_name, "environment": s.environment,
                        "data_classification": s.data_classification,
                        "risk_tier": s.risk_tier,
                        "lifecycle_status": s.lifecycle_status,
                        "retired": s.lifecycle_status == "retired",
                        "created_at": _iso(s.created_at),
                        "updated_at": _iso(s.updated_at)} for s in systems],
        # Who changed what, and — from R1 — what the governance values were
        # before. `detail` is customer-facing by construction: its writers record
        # that a secret changed, never the secret.
        "account_actions": [{"actor_email": a.actor_email, "action": a.action,
                             "target": a.target, "detail": a.detail,
                             "created_at": _iso(a.created_at)} for a in actions],
        # ⚠ `note` IS EXPORTED HERE AND NOWHERE ELSE, and the two are consistent.
        # It is excluded from the EVIDENCE surfaces — the `human_review_resolved`
        # event payload, the ledger export, the Compliance Passport — because it
        # is free text a reviewer typed and those artefacts are content-blind.
        # This bundle is the opposite kind of document: the subject asking for
        # their own data back, including the words they wrote themselves.
        # `id` is here because the resolution event's payload names it as
        # `review_id`, and the sentence in EXPORT_EXCLUSIONS["audit_events"] says
        # that row is carried in full. Every field of that payload is in this
        # projection: review_id, resolution, resolved_by, resolved_at,
        # escalation_reason, escalation_risk_score — and its event_hash beside
        # them. Add a field to the event and it is added here, or that sentence
        # stops being true.
        "human_reviews": [{"id": str(h.id), "seq": seq,
                           "status": h.status, "resolution": h.resolution,
                           "reason": h.reason, "risk_score": h.risk_score,
                           "note": h.note, "created_at": _iso(h.created_at),
                           "resolved_at": _iso(h.resolved_at),
                           "resolved_by": h.resolved_by,
                           "resolution_event_hash": event_hash}
                          for h, seq, event_hash in reviews],
        # ⚠ #269: THE SAME PROJECTION AS GET /v1/logs/export, NOT A SUMMARY OF IT.
        # The nine columns this used to carry could not be verified: the chain
        # hash is taken over seventeen inputs, thirteen of which were absent, so
        # `verifier/foxy_verify.py` pointed at this bundle recomputed nothing.
        # Every field added here is a hash, a bounded label, a count or a
        # timestamp — `event_metadata` is allowlisted and length-capped at ingest
        # (`schemas.LogIngest._metadata_is_content_blind`) and `local_verdict` is
        # derived from it — so content-blindness is unchanged: no prompt or
        # response text exists in this table to export.
        "ledger": [_export_row(r) for r in logs],
        # ── added closing #252 ────────────────────────────────────────────
        # Sign-in activity, and the sharpest of the omissions. Failed attempts are
        # included: "somebody tried to sign in as me from this network" is the half
        # of a sign-in trail a subject most needs. #439 · the table no longer holds
        # the plain IP or user agent; what it holds, and what goes here, is the
        # network class (/24 or /48) and the browser + OS family — under the old
        # `ip` / `user_agent` keys and by name. The keyed hashes are withheld (see
        # EXPORT_WITHHELD_FIELDS), like `key_hash`.
        "login_events": [_login_row(e) for e in logins],
        # #361 · the devices the new-device alert remembers, per user, for 12
        # months from last use. `fingerprint` is a one-way, server-keyed hash of a
        # browser family and a network class; it holds no IP and no user-agent,
        # and the subject cannot be identified from it without the server's
        # pepper — which is why the hash itself is safe to hand back.
        "known_devices": [{"email": email, "fingerprint": d.fingerprint,
                           "first_seen": _iso(d.first_seen),
                           "last_seen": _iso(d.last_seen)} for d, email in devices],
        # #549 · each acceptance of the Terms and the Privacy Policy: the versions,
        # the page it was given on, and when. The table holds nothing else.
        "terms_acceptances": [{"terms_version": t.terms_version,
                               "privacy_version": t.privacy_version, "source": t.source,
                               "accepted_at": _iso(t.accepted_at)} for t in accepted],
        # L54 · Live proof's results, with the times in the canonical form `evidence_hash` is taken over, through
        # the helper `GET /v1/proof` uses (`proof.shown_time`; rework 1, R6: to the second, never a 500), so the
        # hash recomputes from this file and the top-level org_id.
        "proof_checks": [{"check": c.check_name, "result": c.result, "ran_at": shown_time(c.ran_at),
                          "period_start": shown_time(c.period_start),
                          "period_end": shown_time(c.period_end),
                          "evidence": c.evidence, "evidence_hash": c.evidence_hash} for c in proofs],
        # L62 · check 12's daily counts and the purges' receipts: numbers, kinds and times only.
        "judge_payload_daily": [{"day": j.day.isoformat(), "handed": j.handed, "unlisted": j.unlisted,
                                 "newest_unlisted_seq": j.newest_unlisted_seq, "never_sent": j.never_sent}
                                for j in judge_counts],
        "deletion_receipts": [{"kind": r.kind, "day": r.day.isoformat(), "removed": r.removed,
                               "period_days": r.period_days,
                               "cutoff": shown_time(r.cutoff), "purged_at": shown_time(r.purged_at)}
                              for r in receipts],
        # L63 · the day digests, as the evidence pack shows them (the publication never carries its error text)
        "proof_digests": [_digest_export(d) for d in digests],
        # L66 · every Company profile version, whole: the answers, who saved them and when, and the two hashes, so
        # the chain recomputes from this file alone (`company_profile.version_hash`, recipe 1).
        "profile_versions": [company_profile.version_row(v) for v in profile_versions],
        # What this workspace was told, and whether anyone read it. Bodies are
        # templated from policy tags, risk scores and colleague emails — checked
        # at every writer; nothing here can carry prompt or response content.
        "notifications": [{"kind": n.kind, "title": n.title, "body": n.body,
                           "level": n.level, "target_type": n.target_type,
                           "target_id": n.target_id, "read_at": _iso(n.read_at),
                           "created_at": _iso(n.created_at)} for n in notes],
        # Customer-configured integrations. The signing key and the client secret
        # (`signing_key_enc`, `client_secret_key_enc`) are the only columns withheld
        # — the api_keys pattern, not a new one.
        "webhook_subscriptions": [{"url": w.url, "events": w.events,
                                   "active": w.active, "last_status": w.last_status,
                                   "last_delivery_at": _iso(w.last_delivery_at),
                                   "created_at": _iso(w.created_at)} for w in hooks],
        "sso_connections": [{"email_domain": s.email_domain, "issuer": s.issuer,
                             "client_id": s.client_id, "active": s.active,
                             "created_at": _iso(s.created_at)} for s in sso],
        # One row per day, so bounded by the workspace's age however busy it is.
        "usage_daily": [{"day": _iso(u.day), "logs_count": u.logs_count,
                         "tokens_sum": u.tokens_sum, "breach_count": u.breach_count,
                         "graded_count": u.graded_count, "failed_count": u.failed_count,
                         "pending_count": u.pending_count,
                         "computed_at": _iso(u.computed_at)} for u in usage],
        # Who extracted what, and when. NOT a recursion: `GET /v1/account/export`
        # writes no ExportJob — only `POST /v1/exports` does — so this bundle
        # records the compliance exports a human asked for and never itself.
        # `file_ref` is omitted because the server keeps no archive and it is
        # reserved; `params` is the range the requester chose.
        "export_jobs": [{"requested_by": j.requested_by, "type": j.type,
                         "params": j.params, "status": j.status,
                         "created_at": _iso(j.created_at),
                         "completed_at": _iso(j.completed_at)} for j in jobs],
        # That a billing event happened, not the provider's copy of it. The raw
        # `payload` is withheld and said so in export_scope: it is a third
        # party's record in a shape we do not control and cannot make a claim
        # about, and they are a separate controller you can ask directly.
        "payment_events": [{"provider": p.provider, "type": p.type,
                            "status": p.status, "received_at": _iso(p.received_at),
                            "processed_at": _iso(p.processed_at)} for p in payments],
        "stripe_events": [{"type": s.type, "status": s.status,
                           "received_at": _iso(s.received_at),
                           "processed_at": _iso(s.processed_at)} for s in stripes],
    }
    # ⚠ #269: `org_id` AND `anchor` ARE VERIFIER INPUTS, NOT DECORATION.
    # `org_id` is the FIRST field of the hashed event, so a bundle without it at
    # the top level recomputes every row against `None` and every row fails —
    # the chain would read as tampered when nothing had been touched. `anchor`
    # is the receipt the offline anchor check compares against; without it a
    # bundle that plainly carries anchor rows under `anchors` was told "no
    # anchor receipt in this export". Both are already in this workspace's own
    # data (`organization.id`, the `anchors` section); neither adds a category.
    # ⚠ #271: `page` SITS BESIDE THEM FOR THE SAME REASON — it is a verifier
    # input, not decoration. It names the seq range the `ledger` section holds and
    # the chain hash it continues from, and without it a bundle whose ledger stops
    # at EXPORT_PAGE_MAX rows is a truncated chain with nothing saying so.
    bundle = {"export_scope": _export_scope(bundle, ledger_page),
              "org_id": str(admin.org_id),
              "anchor": _anchor_export(latest_anchor(db, admin.org_id)),
              "page": ledger_page,
              **bundle}
    fname = f"foxy-account-export-{admin.org_id}.json"
    return Response(content=json.dumps(bundle, indent=2, default=str),
                    media_type="application/json",
                    headers={"Content-Disposition": f'attachment; filename="{fname}"'})


# ─────────────── invoice PDF link (P2 · §E) ────────────────────────────────

@router.get("/v1/invoices/{invoice_id}/link")
@limiter.limit("10/minute")
def invoice_link(
    request: Request,
    invoice_id: str,
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """Resolve a Stripe hosted-invoice / PDF URL for one of the org's invoices.
    503 when billing isn't configured; 404 for an unknown invoice, and for a receipt
    Stripe never issued (manual or Paddle: no `stripe_invoice_id`), before any call.

    #506 · exempt from the dashboard lock on purpose (`auth._GATE_EXEMPT`: a locked
    customer must still see what they paid), and each call reaches Stripe, so it is
    limited like its neighbours."""
    s = get_settings()
    if not s.stripe_secret_key:
        raise HTTPException(status_code=503, detail="billing not configured")
    try:
        iid = uuid.UUID(str(invoice_id))
    except ValueError:
        raise HTTPException(status_code=422, detail="invalid invoice id")
    inv = db.execute(
        select(Invoice).where(Invoice.id == iid, Invoice.org_id == admin.org_id)
    ).scalar_one_or_none()
    if inv is None:
        raise HTTPException(status_code=404, detail="invoice not found")
    if not inv.stripe_invoice_id:
        raise HTTPException(status_code=404, detail="no hosted invoice available")
    try:
        import stripe
        stripe.api_key = s.stripe_secret_key
        obj = stripe.Invoice.retrieve(inv.stripe_invoice_id)
        url = obj.get("hosted_invoice_url") or obj.get("invoice_pdf")
        if not url:
            raise HTTPException(status_code=404, detail="no hosted invoice available")
        return {"url": url}
    except HTTPException:
        raise
    except Exception as exc:                 # noqa: BLE001
        log.warning("invoice link failed: %s", exc)
        raise HTTPException(status_code=502, detail="could not fetch invoice link")


# ─────────────────────────── onboarding checklist (P4) ───────────────────────
class OnboardingUpdate(BaseModel):
    dismissed: bool | None = None
    # P3 §5 · the walkthrough's own state, kept separate from the checklist's
    # `dismissed`. Two fields rather than one status string because they answer
    # different questions: `completed` retires the tutorial for good, `skipped`
    # only defers it — and §5.3 requires a skipped tour to come BACK next login.
    tutorial_completed: bool | None = None
    tutorial_skipped: bool | None = None
    # L66 (M4) · the Company profile pop-up's answer: once either is stored, it is not offered again.
    profile_prompt: Literal["skipped", "saved"] | None = None


def _onboarding_state(user: User, db: Session) -> dict:
    """Compute the checklist live from real data (active key / first logged call / team>1) and merge
    the persisted dismissal. Never fabricated — every step reflects the org's actual data."""
    has_key = db.execute(
        select(func.count()).select_from(ApiKey)
        .where(ApiKey.org_id == user.org_id, ApiKey.status == "active")
    ).scalar_one() > 0
    logged = db.execute(
        select(func.count()).select_from(AuditLog).where(AuditLog.org_id == user.org_id)
    ).scalar_one() > 0
    team = db.execute(
        select(func.count()).select_from(User).where(User.org_id == user.org_id)
    ).scalar_one() > 1
    steps = [
        {"key": "api_key", "done": has_key, "title": "Create an API key",
         "desc": "Mint a key for your app or SDK. It is shown once.",
         "page": "keys", "label": "Create key"},
        {"key": "first_log", "done": logged, "title": "Log your first AI interaction",
         "desc": "Wrap a call with the @foxy.audit SDK; only hashes leave your machine.",
         "page": "keys", "label": "Get started"},
        {"key": "invite_team", "done": team, "title": "Invite your team",
         "desc": "Add a teammate so they can review the audit trail.",
         "page": "settings", "label": "Invite"},
    ]
    state = user.onboarding_state or {}
    return {
        "steps": steps,
        "done": sum(1 for s in steps if s["done"]),
        "total": len(steps),
        "complete": has_key and logged,          # essentials live → the checklist retires
        "dismissed": bool(state.get("dismissed")),
        # P3 §5 · the walkthrough, ADDITIVE. Every key above is untouched: the
        # desktop console reads this same payload (dashboard.py `_on_onboarding`)
        # and a renamed or dropped key would break a shipped client.
        #
        # `enabled` is the server-side kill switch (§5.5) — the dashboard is a
        # static file and cannot read Settings, so the flag has to reach it on a
        # response it already fetches. `completed` is the per-user, per-account
        # record that survives a new device (§5.6); `skipped` is why a deferred
        # tour is offered again on the next login (§5.3).
        "tutorial": {
            "enabled": bool(get_settings().first_run_tutorial_enabled),
            "completed": bool(state.get("tutorial_completed")),
            "skipped": bool(state.get("tutorial_skipped")),
        },
        # L66 (M4) · the Company profile pop-up, ADDITIVE like `tutorial`. The rule is the server's, so no page
        # copies it: offered to someone who may edit the profile, while the company part has never been saved and
        # this person has neither saved nor skipped it. Existing workspaces see it once; viewers never.
        "profile_prompt": {
            "offer": (may_edit_profile(user) and not state.get("profile_prompt")
                      and not company_profile.company_saved(db, user.org_id)),
            "state": state.get("profile_prompt"),
        },
    }


@router.get("/v1/onboarding")
def get_onboarding(user: User = Depends(require_user), db: Session = Depends(get_db)):
    """The onboarding checklist (live completion + persisted dismissal)."""
    return _onboarding_state(user, db)


@router.put("/v1/onboarding")
def put_onboarding(body: OnboardingUpdate, user: User = Depends(require_user),
                   db: Session = Depends(get_db)):
    """Persist the onboarding state (currently: dismissal). Per-user UI preference."""
    state = dict(user.onboarding_state or {})
    if body.dismissed is not None:
        state["dismissed"] = bool(body.dismissed)
    if body.tutorial_completed is not None:
        state["tutorial_completed"] = bool(body.tutorial_completed)
        # Finishing clears the deferral: a completed tour is not also a pending
        # one, and leaving both set would re-offer it for ever (§5.3).
        if body.tutorial_completed:
            state["tutorial_skipped"] = False
    if body.tutorial_skipped is not None:
        state["tutorial_skipped"] = bool(body.tutorial_skipped)
    if body.profile_prompt is not None:
        state["profile_prompt"] = body.profile_prompt
    user.onboarding_state = state
    resp = _onboarding_state(user, db)   # compute BEFORE commit — require_user's RLS GUC is still set
    db.commit()
    return resp


# ─────────────────────────── export history / jobs (P11) ─────────────────────
# "logs_bundle" is /v1/logs/export?format=bundle — the ledger plus the standalone
# verifier. ExportJob.type is String(32), so it needed no migration.
_EXPORT_TYPES = {"passport", "logs_csv", "logs_json", "logs_bundle"}


class ExportCreate(BaseModel):
    type: str
    params: dict | None = None


def _export_dict(j: ExportJob) -> dict:
    return {
        "id": str(j.id), "type": j.type, "params": j.params or {}, "status": j.status,
        "requested_by": j.requested_by,
        "created_at": j.created_at.isoformat() if j.created_at else None,
        "completed_at": j.completed_at.isoformat() if j.completed_at else None,
    }


@router.post("/v1/exports")
def create_export(body: ExportCreate, user: User = Depends(require_user),
                  db: Session = Depends(get_db)):
    """Record a compliance export in the history/audit trail. The file itself is produced by the
    existing /v1/logs/export or /v1/passport endpoints — the server keeps NO archive, so this is the
    who/what/when record (also mirrored into account_actions)."""
    t = (body.type or "").strip()
    if t not in _EXPORT_TYPES:
        raise HTTPException(status_code=422, detail="unknown export type")
    now = datetime.now(timezone.utc)
    job = ExportJob(id=uuid.uuid4(), org_id=user.org_id, requested_by=user.email, type=t,
                    params=(body.params or {}), status="completed",
                    created_at=now, completed_at=now)
    db.add(job)
    account_audit.record_account_action(
        db, org_id=user.org_id, actor_email=user.email, action="export.create", target=t)
    db.commit()
    return _export_dict(job)


@router.get("/v1/exports")
def list_exports(user: User = Depends(require_user), db: Session = Depends(get_db)):
    """The org's recent export history (newest first)."""
    rows = db.execute(
        select(ExportJob).where(ExportJob.org_id == user.org_id)
        .order_by(ExportJob.created_at.desc()).limit(100)
    ).scalars().all()
    return {"items": [_export_dict(j) for j in rows]}


@router.get("/v1/exports/{export_id}")
def get_export(export_id: str, user: User = Depends(require_user), db: Session = Depends(get_db)):
    try:
        eid = uuid.UUID(export_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="not found")
    j = db.get(ExportJob, eid)          # RLS-scoped by require_user → cross-org rows are invisible
    if j is None or j.org_id != user.org_id:
        raise HTTPException(status_code=404, detail="not found")
    return _export_dict(j)


# ─────────────────────────── profile + preferences (P14) ─────────────────────
class ProfileUpdate(BaseModel):
    full_name: str | None = None


@router.put("/v1/account/profile")
def update_profile(body: ProfileUpdate, user: User = Depends(require_user),
                   db: Session = Depends(get_db)):
    """Set the signed-in user's display name (identity defaults to email; uses the name once set —
    drives the avatar initial + greeting). Audited via account_actions."""
    user.full_name = (body.full_name or "").strip()[:120] or None
    account_audit.record_account_action(
        db, org_id=user.org_id, actor_email=user.email, action="account.profile_update")
    db.commit()
    return {"full_name": user.full_name}


# ───────────────────────────── avatar (P6c) ──────────────────────────────────
# THE FIRST FILE-UPLOAD SURFACE IN THIS BACKEND. Everything below treats the
# request body as hostile, because it is the only endpoint here that accepts
# bytes a user chose rather than fields a schema shaped.
#
# The threat is not "someone uploads a big file". It is that an image upload is
# the classic way to get attacker-controlled bytes written to a server's disk
# and then served back to a browser. Four things stop that, in this order:
#
#   1. A SIZE CAP BEFORE THE READ. Content-Length is checked first because it is
#      free, then the read itself is bounded — a lying or absent header must not
#      be able to pull more than the cap into memory.
#   2. DECODE, DO NOT SNIFF. The filename and the client's Content-Type are both
#      attacker-controlled and neither is consulted. Pillow decoding the bytes is
#      the only thing that establishes this is an image, and `.load()` forces the
#      actual pixel work rather than just parsing a header.
#   3. RE-ENCODE ONTO A FRESH CANVAS. The output is a NEW Image the server drew,
#      not the input with its metadata rewritten. That is what strips EXIF, ICC
#      profiles, PNG text chunks and anything hiding after the image data — a
#      polyglot file that is both a valid PNG and a valid script does not survive
#      being redrawn as pixels.
#   4. THE SERVER NAMES THE FILE. `{user_id}.png` from the session, never from
#      the request. There is no path component the caller can influence, so
#      traversal is not defended against here — it is unreachable.
#
# Rate-limited because decode is CPU work: a 5 MB image is cheap to send and
# expensive to open, which is the shape of an asymmetric DoS.
MAX_AVATAR_BYTES = 5 * 1024 * 1024
AVATAR_PX = 256
# The only plugins Image.open may try, so no other opener sees the bytes. The
# JPEG opener can still hand back an MPO (a JPEG holding several pictures); the
# format is checked before load(), so it is refused undecoded (#596).
_AVATAR_FORMATS = ("PNG", "JPEG", "WEBP")
# A side longer than this is refused before load(), and a WebP's before
# Image.open. A 256 px avatar never needs more, and the dashboard never sends
# more than 256 px (#596, #598). #599 · 2048, not 4096: libwebp's canvas at
# open and a PNG's decode are a quarter of what they were at the cap.
AVATAR_MAX_SIDE = 2048
# One message per cause (#596). Pillow cannot tell a damaged PNG, JPEG or WebP
# header from a file of another format, so the format message is true of both.
_NOT_A_FORMAT = "that file is not a readable PNG, JPEG or WebP image"
_MULTI_PICTURE = "that photo holds more than one picture; save it as a single JPEG or PNG"
_TOO_LARGE = f"image must be {AVATAR_MAX_SIDE} x {AVATAR_MAX_SIDE} pixels or smaller"
_UNREADABLE = "that file is not a readable image"
# #599 · the server failed, not the file: a fault in the redraw (memory, the encoder), logged with its traceback.
_NOT_PROCESSED = "that image could not be processed"


def _avatar_path_for(user: User) -> pathlib.Path:
    return pathlib.Path(get_settings().avatar_dir) / f"{user.id}.png"


def _webp_size(raw: bytes) -> tuple[int, int] | None:
    """The width and height a WebP's first chunk declares, read without Pillow (#598), or None when the header
    cannot be read, which no WebP decoder could open either. `VP8 ` (lossy) holds them after the start code in 14
    bits each, `VP8L` (lossless) after its signature byte, less one, in 14 bits each, and `VP8X` (extended) as the
    canvas size, less one, in 24 bits each."""
    kind = raw[12:16]
    if kind == b"VP8 " and len(raw) >= 30 and raw[23:26] == b"\x9d\x01\x2a":
        w, h = struct.unpack("<HH", raw[26:30])
        return w & 0x3FFF, h & 0x3FFF
    if kind == b"VP8L" and len(raw) >= 25 and raw[20] == 0x2F:
        (bits,) = struct.unpack("<I", raw[21:25])
        return (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
    if kind == b"VP8X" and len(raw) >= 30:
        w, h = struct.unpack("<II", raw[24:27] + b"\x00" + raw[27:30] + b"\x00")
        return w + 1, h + 1
    return None


@router.post("/v1/account/avatar")
@limiter.limit("6/minute")
def upload_avatar(request: Request, file: UploadFile = File(...),
                  user: User = Depends(require_user),
                  db: Session = Depends(get_db)):
    """Replace the signed-in user's avatar. Audited as account.avatar_set.

    #599 · a plain `def`, so FastAPI runs it on its thread pool: the decode, the redraw and the write are CPU and
    disk work, and as `async def` they held the event loop (about 0.57 s for a 4096 x 3072 photo) while every other
    request on this worker waited."""
    import io as _io

    # 1 · the cap, before anything is read. The header is a claim; the bounded
    # read below is what enforces it.
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_AVATAR_BYTES:
        raise HTTPException(status_code=413, detail="image must be 5 MB or smaller")
    raw = file.file.read(MAX_AVATAR_BYTES + 1)
    if len(raw) > MAX_AVATAR_BYTES:
        raise HTTPException(status_code=413, detail="image must be 5 MB or smaller")
    if not raw:
        raise HTTPException(status_code=400, detail="no image was uploaded")

    # 2 · decode. A WebP's size is read first, without Pillow: libwebp sets aside
    # the canvas inside Image.open, before any check after it can run, and
    # Pillow refuses there only a header over twice MAX_IMAGE_PIXELS (#598).
    # The PNG and JPEG openers set aside nothing at open, so theirs is read
    # from what Image.open returns. Anything the PNG, JPEG and WebP plugins will
    # not open is not an avatar, whatever it was called or claimed to be. The
    # format, the sides and the pixel count come from the header and are checked
    # before load(), so an MPO, an image over the avatar cap and a bomb are
    # refused undecoded. Pillow refuses a header over twice MAX_IMAGE_PIXELS at
    # open but only warns between once and twice, so its limit is checked here
    # too; None is Pillow's "no limit". A bomb Pillow raises at open is a
    # refusal, not a 500.
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        size = _webp_size(raw)
        if size is None:
            raise HTTPException(status_code=400, detail=_NOT_A_FORMAT)
        if max(size) > AVATAR_MAX_SIDE:
            raise HTTPException(status_code=400, detail=_TOO_LARGE)
    try:
        from PIL import Image, ImageFile
    except ImportError:                                    # pragma: no cover
        log.error("Pillow is not installed; avatar upload is unavailable")
        raise HTTPException(status_code=503, detail="image processing unavailable")
    try:
        with Image.open(_io.BytesIO(raw), formats=_AVATAR_FORMATS) as src:
            fmt = (src.format or "").upper()
            if fmt == "MPO":
                raise HTTPException(status_code=400, detail=_MULTI_PICTURE)
            if fmt not in _AVATAR_FORMATS:
                raise HTTPException(status_code=400, detail=_NOT_A_FORMAT)
            w, h = src.size
            limit = Image.MAX_IMAGE_PIXELS
            if w > AVATAR_MAX_SIDE or h > AVATAR_MAX_SIDE or (limit is not None and w * h > limit):
                raise HTTPException(status_code=400, detail=_TOO_LARGE)
            if fmt == "JPEG":
                # #599 · a JPEG decodes at 1/2, 1/4 or 1/8 scale: the smallest that still covers the avatar on
                # both sides, so a 2048 px photo decodes at 256 px, not 2048.
                src.draft(None, (AVATAR_PX, AVATAR_PX))
            # L41 · #642 · importing weasyprint sets Pillow's process-wide LOAD_TRUNCATED_IMAGES, and the first
            # Passport render imports it: from then on load() filled a cut-off file in and it was stored. The
            # Passport draws only its own images, so the process keeps Pillow strict: decoded whole, or refused.
            ImageFile.LOAD_TRUNCATED_IMAGES = False
            src.load()

            # 3 · redraw, from the image just decoded: no second open, so no
            # second decode. Centre-crop to a square first so a wide photo is not
            # squashed, then paste onto a canvas this process created. The new
            # image inherits no `info` dict, which is where EXIF, ICC and PNG text
            # chunks would have been. #599 · the crop comes before the RGBA copy,
            # so that copy is the square (a square upload is not cropped at all),
            # and a fault here is the server's, not the file's: its own message, a
            # 500, and the traceback in the log.
            try:
                w, h = src.size                      # after draft(), a JPEG's decoded size
                side = min(w, h)
                if w != h:
                    src = src.crop(((w - side) // 2, (h - side) // 2,
                                    (w - side) // 2 + side, (h - side) // 2 + side))
                src = src.convert("RGBA")
                src = src.resize((AVATAR_PX, AVATAR_PX), Image.LANCZOS)
                canvas = Image.new("RGBA", (AVATAR_PX, AVATAR_PX), (0, 0, 0, 0))
                canvas.paste(src, (0, 0), src)
                buf = _io.BytesIO()
                canvas.save(buf, format="PNG", optimize=True)
            except Exception:
                log.exception("could not redraw the avatar of user %s", user.id)
                raise HTTPException(status_code=500, detail=_NOT_PROCESSED)
    except HTTPException:
        raise
    except Image.UnidentifiedImageError:
        raise HTTPException(status_code=400, detail=_NOT_A_FORMAT)
    except Image.DecompressionBombError:
        raise HTTPException(status_code=400, detail=_TOO_LARGE)
    except Exception:
        raise HTTPException(status_code=400, detail=_UNREADABLE)

    # 4 · write. The name comes from the session, so there is no caller-supplied
    # path component to sanitise. Written to a temp file and moved into place so
    # a crash mid-write cannot leave a half-PNG where a valid one used to be.
    # L17 rework 1 · each upload's temp file has its own name: two uploads by one
    # user run at once on the thread pool, and with one shared name the second
    # write truncated the first's file and the second move found nothing there.
    # A move that fails removes its own file, which the workspace purge would not.
    dest = _avatar_path_for(user)
    tmp = dest.with_name(f"{dest.stem}.{uuid.uuid4().hex}.png.tmp")
    written = False
    try:
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_bytes(buf.getvalue())
        written = True
        tmp.replace(dest)
    except OSError as exc:
        if written and isinstance(exc, FileNotFoundError) and not tmp.exists():
            # #605 · removing the avatar sweeps this user's temporary files, this upload's among them, between
            # its write and its move. The removal is what the user asked for last, so nothing is put back.
            raise HTTPException(status_code=409,
                                detail="The photo was removed while it uploaded. Upload it again.") from None
        log.exception("could not write avatar for user %s", user.id)
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            log.warning("could not remove the temporary avatar file of user %s", user.id)
        raise HTTPException(status_code=500, detail="could not save the image")

    user.avatar_path = str(dest)
    user.avatar_updated_at = datetime.now(timezone.utc)
    account_audit.record_account_action(
        db, org_id=user.org_id, actor_email=user.email, action="account.avatar_set")
    db.commit()
    return {"has_avatar": True,
            "avatar_updated_at": user.avatar_updated_at.isoformat()}


@router.delete("/v1/account/avatar")
def delete_avatar(user: User = Depends(require_user), db: Session = Depends(get_db)):
    """Remove the signed-in user's avatar. Audited as account.avatar_clear.

    The columns are cleared even if the unlink fails: the row is what the rest of
    the product reads, so a file left behind by a full disk or a permissions
    change is litter, while a row still claiming a photo is a broken image."""
    dest = _avatar_path_for(user)
    try:
        dest.unlink(missing_ok=True)
    except OSError:
        log.warning("could not unlink avatar for user %s", user.id)
    # L17 rework 1 · and what an upload stopped between its write and its move
    # left (`<user>.<uuid>.png.tmp`, the old `<user>.png.tmp`): the user's photo
    # too, under a name no later upload overwrites. Tried even when the PNG's
    # unlink failed.
    try:
        for stray in dest.parent.glob(f"{user.id}.*.tmp"):
            stray.unlink(missing_ok=True)
    except OSError:
        log.warning("could not unlink a temporary avatar file of user %s", user.id)
    user.avatar_path = None
    user.avatar_updated_at = None
    account_audit.record_account_action(
        db, org_id=user.org_id, actor_email=user.email, action="account.avatar_clear")
    db.commit()
    return {"has_avatar": False}


@router.get("/v1/account/avatar")
def get_avatar(user: User = Depends(require_user)):
    """The signed-in user's OWN avatar, and only ever their own.

    There is no id parameter — not an ignored one, none at all. The path is
    derived from the session, so "let me see someone else's picture" is not a
    request this endpoint can express. That is deliberate: an avatar is not
    public here, and the cheapest way to never leak one across tenants is to
    give the caller no way to name a different file.

    Cached private + short: long enough that a page with the avatar in the top
    bar and the settings card does not fetch it twice, short enough that a
    removal is not still on screen minutes later. `private` keeps it out of any
    shared proxy — this is one user's photo, not a static asset."""
    dest = _avatar_path_for(user)
    if not user.avatar_path or not dest.is_file():
        raise HTTPException(status_code=404, detail="no avatar set")
    return FileResponse(dest, media_type="image/png",
                        headers={"Cache-Control": "private, max-age=60"})


# Every key here must be READ by something. notify_product_updates and
# notify_security_alerts were removed with their switches (P3 §6): nothing sent
# product updates, and after P3 §3 new-device alerts are deliberately not
# opt-out-able, so a switch offering to silence them would have been a lie.
# test_pref_switches_are_real.py fails if a key without a consumer is added back.
_ALLOWED_PREFS = {"hide_sensitive_metadata",
                  # Settings → Notifications (D-S). Consumed by app/user_notifications.py:
                  # breach alerts + weekly digest default ON (absent = deliver), key-rotation
                  # reminders are opt-in (absent = don't deliver) — matching the UI defaults.
                  "notify_breach_alerts", "notify_weekly_digest", "notify_key_rotation_reminders"}


class PreferencesUpdate(BaseModel):
    preferences: dict


@router.get("/v1/account/preferences")
def get_preferences(user: User = Depends(require_user)):
    return {"preferences": user.preferences or {}}


@router.put("/v1/account/preferences")
def update_preferences(body: PreferencesUpdate, user: User = Depends(require_user),
                       db: Session = Depends(get_db)):
    """Merge the allowed boolean preferences into the user's JSONB bag (unknown keys ignored)."""
    cur = dict(user.preferences or {})
    for k, v in (body.preferences or {}).items():
        if k in _ALLOWED_PREFS:
            cur[k] = bool(v)
    user.preferences = cur
    db.commit()
    return {"preferences": cur}


# ─────────────────────────── notifications center (P16) ──────────────────────
# Rows are GENERATED FROM REAL EVENTS via an idempotent sync-on-read (recent policy breaches, deduped
# by seq) — never fabricated. Bounded to the most recent breaches; new breaches notify on the next read.
# L33 · #619 · D2 · the breach the Breach badge names (`logs.BADGE_BREACH`), graded: the bell does not announce a row
# the host blocked or redacted as a breach.
_NOTIF_BREACH = (AuditLog.grading_status == "graded") & BADGE_BREACH



def _sync_notifications(db: Session, user: User) -> None:
    """Stage (no commit) notification rows for recent breaches not yet notified. Runs under the
    require_user RLS GUC; the caller commits once so the GUC survives the surrounding read."""
    recent = db.execute(
        select(AuditLog.seq, AuditLog.policy_tag, AuditLog.gemini_verdict, AuditLog.created_at)
        .where(AuditLog.org_id == user.org_id, _NOTIF_BREACH)
        .order_by(AuditLog.seq.desc()).limit(20)
    ).all()
    if not recent:
        return
    seqs = [str(r.seq) for r in recent]
    seen = set(db.execute(
        select(Notification.target_id).where(
            Notification.org_id == user.org_id, Notification.kind == "breach",
            Notification.target_id.in_(seqs))
    ).scalars().all())
    for r in recent:
        tid = str(r.seq)
        if tid in seen:
            continue
        try:
            risk = int((r.gemini_verdict or {}).get("risk_score") or 0)
        except (TypeError, ValueError):
            risk = 0
        level = "critical" if risk >= 70 else ("warning" if risk >= 40 else "info")
        tag = r.policy_tag or "policy"
        db.add(Notification(
            org_id=user.org_id, user_id=None, kind="breach",
            title=f"Policy breach: {tag}",
            body=f"A '{tag}' interaction was flagged (risk {risk}). Review it under Threats.",
            level=level, target_type="ledger", target_id=tid,
            created_at=r.created_at or datetime.now(timezone.utc)))


def _seen_by(user: User) -> list:
    """Cutover-security rework 2 SR10 · the rows `user` may list, read or mark read: a member never reaches the
    kinds listed to a workspace's admins only (`user_notifications.ADMIN_ONLY_KINDS`, the refused-sign-in
    tripwire), so neither their list nor their "mark all read" touches them."""
    if user.role == "admin":
        return []
    return [Notification.kind.notin_(user_notifications.ADMIN_ONLY_KINDS)]


def _notif_dict(n: Notification) -> dict:
    return {
        "id": str(n.id), "kind": n.kind, "title": n.title, "body": n.body, "level": n.level,
        "target_type": n.target_type, "target_id": n.target_id, "read": n.read_at is not None,
        "created_at": n.created_at.isoformat() if n.created_at else None,
    }


@router.get("/v1/notifications")
def list_notifications(user: User = Depends(require_user), db: Session = Depends(get_db),
                       limit: int = Query(default=30, ge=1, le=100),
                       page: int = Query(default=1, ge=1, description="1-indexed page"),
                       unread_only: bool = False,
                       kind: str | None = Query(default=None, max_length=32, pattern=r"^[a-z_]+$")):
    """The org's notifications (newest first), the unread count, and the total.

    `kind` (#109) filters in SQL beside `unread_only`, and `total` is then the
    count of what matched. The dashboard used to apply a kind filter in the
    browser over the one page the server had returned and feed its pager
    `items.length`, so on a busy workspace "Breaches" found only the breaches
    on page 1 and read as "you have none". `unread` stays the org's own count
    whatever the filter -- it is the badge, not the page.

    `page` mirrors /v1/logs (1-indexed, paired with `limit`) because the
    dashboard's notifications PAGE has to reach the whole history, not just the
    newest `limit`. The top-bar panel keeps calling this with limit=30 and no
    page, which is page 1 — unchanged. `total` is additive; existing callers
    ignore it.

    Without this the page could only ever show the newest 100 rows, since limit
    is capped there, and an audit surface that silently stops at 100 is the same
    defect as one that silently stops at 30."""
    _sync_notifications(db, user)                 # stages rows (no commit)
    db.flush()                                    # autoflush is off — flush so the SELECT sees new rows
    scope = [Notification.org_id == user.org_id, *_seen_by(user)]
    narrow = []                                   # the caller's filter, over the org
    if unread_only:
        narrow.append(Notification.read_at.is_(None))
    if kind:
        narrow.append(Notification.kind == kind)
    scope.extend(narrow)
    # ONE aggregate for both counts. Two separate COUNTs would make this three
    # round trips where the endpoint used to take two, and every extra
    # statement holds the transaction — and its locks — open a little longer
    # against a test fixture that TRUNCATEs `users` and `organizations`
    # between cases. The filtered total is a FILTER clause on the same scan,
    # so the pager renders no page that cannot be reached.
    matched = func.count(Notification.id)
    if narrow:
        matched = matched.filter(*narrow)
    total, unread = db.execute(
        select(matched,
               func.count(Notification.id).filter(Notification.read_at.is_(None)))
        .where(Notification.org_id == user.org_id, *_seen_by(user))
    ).one()
    total = int(total)
    unread = int(unread)
    rows = db.execute(
        select(Notification).where(*scope)
        .order_by(Notification.created_at.desc())
        .offset((page - 1) * limit).limit(limit)
    ).scalars().all()
    db.commit()                                   # persist the synced rows
    return {"unread": unread, "total": total, "items": [_notif_dict(n) for n in rows]}


@router.post("/v1/notifications/{note_id}/read")
def mark_notification_read(note_id: str, user: User = Depends(require_user),
                           db: Session = Depends(get_db)):
    try:
        nid = uuid.UUID(note_id)
    except ValueError:
        raise HTTPException(status_code=404, detail="not found")
    n = db.get(Notification, nid)                 # RLS-scoped → cross-org invisible
    if n is None or n.org_id != user.org_id or (
            user.role != "admin" and n.kind in user_notifications.ADMIN_ONLY_KINDS):
        raise HTTPException(status_code=404, detail="not found")
    if n.read_at is None:
        n.read_at = datetime.now(timezone.utc)
        db.commit()
    return {"status": "ok"}


@router.post("/v1/notifications/read-all")
def mark_all_notifications_read(user: User = Depends(require_user),
                                db: Session = Depends(get_db)):
    n = db.query(Notification).filter(
        Notification.org_id == user.org_id, Notification.read_at.is_(None), *_seen_by(user)
    ).update({Notification.read_at: datetime.now(timezone.utc)}, synchronize_session=False)
    db.commit()
    return {"status": "ok", "read": int(n)}
