"""Cross-org management for the internal admin site ("site 3").

Mounted under /admin, so paths resolve to /admin/v1/organizations*. Every handler
is guarded by require_platform_role (staff-only); reads are cross-org (no RLS GUC
is set — the docker `foxy` superuser bypasses FORCE RLS, so staff see all orgs).
Every state-changing action writes an admin_actions row in the same transaction.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import urllib.error
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from ..admin_audit import client_ip, record_admin_action
from ..anchor import head_of, latest_anchor
from .. import billing_state, company_profile, notify, paddle, verdicts
from ..auth import require_platform_role, require_step_up_dep, set_org_scope_for_staff
from ..config import get_settings
from ..platform_config import effective_quota
from ..db import get_db
from ..models import AdminAction, ApiKey, AuditLog, Invoice, OrgPolicy, Organization, StaffUser, UsageDaily, User
from .logs import BADGE_BREACH
from .verify import verify_chain

log = logging.getLogger("foxy.admin_orgs")
router = APIRouter()


def _iso(dt):
    return dt.isoformat() if dt else None


class OrgListItem(BaseModel):
    id: str
    name: str
    plan_tier: str | None = None
    subscription_status: str | None = None
    suspended: bool = False
    deleted: bool = False
    contact_email: str | None = None
    created_at: str | None = None
    #: M4a. "approved" once staff approve a demo; "pending" once somebody asked
    #: for one (Book a demo, or a signup under M4a's flag); NULL otherwise. Since
    #: P2 NULL on a free workspace means locked, so the queue reads `access_lock`.
    approval_status: str | None = None
    #: pre-paddle P2 · the dashboard lock's reason, from `billing_state.dashboard_lock`
    #: itself, so the console never keeps a second copy of who is locked.
    #: "account_pending" is the approvals queue (no plan, no grant); any other
    #: value is a workspace that had access and lost it (a demo's week, an
    #: evaluation's window, a payment). None is open.
    access_lock: str | None = None
    #: C3 · THE ENFORCED CAP, read straight off the organisation row — the same
    #: value logs.py's `credits_exhausted` gate tests, and deliberately NOT
    #: platform_config.effective_quota(). None means no cap is applied to this
    #: org, which is what NULL means to the gate (`if quota is not None`), and it
    #: is a REAL state rather than a missing one: every creation path stores
    #: settings.quota_for(plan), which returns None for premium/guardian, and
    #: billing_state nulls it deliberately while an evaluation offer is live.
    #: Resolving a plan default here instead would print a denominator for
    #: exactly the organisations nothing is counting against.
    monthly_log_quota: int | None = None
    #: C3.1 · month-to-date captured events, counted from `audit_logs` — the
    #: SAME source logs.py's credits_exhausted gate counts, so the meter and the
    #: gate finally answer with one number.
    #:
    #: ⚠ NOT usage_daily, and "does that table keep history?" is the wrong
    #: question — it does. The values do not survive. `_ROLLUP_SQL` selects
    #: `created_at >= now() - interval '2 days'`, a ROLLING window, so it spans
    #: three calendar days with a partial oldest slice, and ON CONFLICT DO
    #: UPDATE writes that partial OVER a complete row. At a 300s interval a
    #: day's final stored value covers only its last few minutes. The rollup is
    #: trustworthy for today and yesterday and understates everything before.
    #: Two other readers already escaped it and left the reason behind:
    #: worker.py::_org_history and /v1/usage
    #: (test_usage_reports_days_older_than_the_rollup_window).
    usage_this_month: int = 0
    #: G3 · #71 · WHEN THIS TENANT LAST CAPTURED ANYTHING. The eleven fields
    #: above describe what a workspace IS — plan, subscription, access, contact.
    #: None of them answers "is something wrong with it", which is the question
    #: the orgs list exists to answer, so the console had to open each tenant in
    #: turn to find out.
    #:
    #: MAX(created_at) over `audit_logs`, per org. NULL means the workspace has
    #: never captured a single event — a REAL state and a different fact from
    #: "quiet", which is why it is null here rather than an epoch or a zero.
    #: Serialised UTC ISO like every other timestamp on this list.
    last_event_at: str | None = None


class OrgDetail(OrgListItem):
    suspended_reason: str | None = None
    user_count: int = 0
    api_key_count: int = 0
    total_logs: int = 0
    breaches: int = 0


class SuspendRequest(BaseModel):
    reason: str | None = None


class PlanRequest(BaseModel):
    plan: str
    monthly_log_quota: int | None = None
    #: What the customer actually paid against, when they paid outside the
    #: payment processor — an invoice number, a payment-request id. Free text on
    #: purpose: it names somebody else's record, and we cannot validate the
    #: shape of every one of them. Recorded on the AdminAction, and — since M3f
    #: widened `invoices` to be processor-neutral — also as a customer-visible
    #: receipt with `provider="manual"`. It is NOT written to
    #: `stripe_invoice_id`, which still means a Stripe invoice and nothing else.
    payment_reference: str | None = Field(default=None, max_length=128)
    #: The tier the console showed when staff chose (rework 2): read again under
    #: the row lock, and a workspace that changed since (a purchase landed) is a
    #: 409 rather than a decision taken on a view that is no longer true. Omitted,
    #: nothing is compared, which keeps the deliberate downgrade of a paying
    #: workspace (M3b, test_a_renewal_does_not_undo_a_staff_downgrade) and every
    #: API caller working as before. "" stands for an unset tier.
    from_tier: str | None = Field(default=None, max_length=32)


def _access_lock(o: Organization) -> str | None:
    """The billing lock on this workspace's dashboard, as staff act on it.

    None for a suspended or offboarded workspace (pre-paddle-B rework 1). Its
    access is held by the suspension, which the row already carries as
    ``suspended`` and ``deleted``, and nothing staff approve or sell would open it.
    ``dashboard_lock`` does not read either flag (auth refuses both before any lock
    is asked), so without this a suspended free tenant was counted "awaiting
    approval", sat in the queue and was offered Approve demo. Lifting the
    suspension puts it back, because the rule is read again, not stored.
    """
    if o.suspended or o.deleted_at is not None:
        return None
    lock = billing_state.dashboard_lock(o)
    return lock.reason if lock is not None else None


def _refuse_a_held_workspace(org: Organization) -> None:
    """A staff grant never opens a suspended or offboarded workspace (rework 1).

    A demo started on one would spend its 7 days behind the suspension, and an
    offboarded one is on its way to the purge. Both are a 409 that says which, so
    the person pressing knows what to do first.
    """
    if org.deleted_at is not None:
        raise HTTPException(status_code=409, detail={
            "code": "offboarded",
            "message": "This workspace is offboarded, so it cannot be opened.",
        })
    if org.suspended:
        raise HTTPException(status_code=409, detail={
            "code": "suspended",
            "message": "This workspace is suspended. Lift the suspension first, then open it.",
        })


def _list_item(o: Organization, usage: int = 0, last_event=None) -> OrgListItem:
    return OrgListItem(
        id=str(o.id), name=o.name, plan_tier=o.plan_tier,
        subscription_status=o.subscription_status, suspended=bool(o.suspended),
        deleted=o.deleted_at is not None, contact_email=o.contact_email,
        created_at=o.created_at.isoformat() if o.created_at else None,
        approval_status=o.approval_status,
        access_lock=_access_lock(o),
        monthly_log_quota=o.monthly_log_quota,
        usage_this_month=usage,
        last_event_at=_iso(last_event),
    )


@router.get("/v1/organizations", response_model=list[OrgListItem])
def list_organizations(
    staff: StaffUser = Depends(require_platform_role("viewer")),
    db: Session = Depends(get_db),
    include_deleted: bool = False,
):
    """All tenants (staff cross-org view). Soft-deleted orgs are hidden unless
    include_deleted=true so staff can still audit an offboarded tenant."""
    # G3 · #71 · LAST EVENT SEEN, as a correlated scalar on the SAME statement.
    # One round trip, no N+1, and — measured, not assumed — the only shape that
    # does not read the whole ledger.
    #
    # C3.1 learned this once already (its DISTINCT was 77x slower than driving
    # from `organizations`), and the gap is far wider for a MAX. Synthetic bench
    # at the real distribution, 1,505,000 events over 40 orgs, five with none,
    # PostgreSQL 18.4, EXPLAIN (ANALYZE, BUFFERS):
    #
    #   A  SELECT org_id, max(created_at) FROM audit_logs GROUP BY org_id
    #        Parallel Seq Scan over all 1.5M rows — BEFORE and AFTER VACUUM
    #        158 ms cold · 132-137 ms warm
    #   B  this one, correlated from organizations
    #        Index Only Scan Backward using ix_audit_logs_org_created,
    #        Index Searches: 40, Heap Fetches: 35 -> 0 after VACUUM
    #        1.8 ms cold · 0.18-0.29 ms warm
    #
    # ~470-750x warm. And the reason is structural rather than lucky: a bare
    # GROUP BY has no predicate to seek with, so the planner never uses the
    # index and the cost scales with EVENT count. B does one backward seek per
    # ORG and stops at the first row, so its cost scales with tenant count —
    # forty seeks whether the ledger holds a thousand rows or a billion.
    #
    # ⚠ Heap Fetches is still the number to watch, and it behaves better here
    # than in C3.1's case: unvacuumed it was 35, one per org, not one per event.
    # A vacuum stall makes this slower by a bounded amount rather than flipping
    # it to a different plan.
    #
    # RLS: reads `audit_logs` cross-org, exactly like the month count below and
    # under exactly the same posture — see that comment. Under the confined
    # `foxy_app` role every org would report "never captured" rather than
    # erroring, which on this column would read as an alarm rather than a
    # failure. No new posture is introduced here.
    last_event = (
        select(func.max(AuditLog.created_at))
        .where(AuditLog.org_id == Organization.id)
        .correlate(Organization)
        .scalar_subquery()
    )
    stmt = select(Organization, last_event.label("last_event_at")).order_by(
        Organization.created_at.desc())
    if not include_deleted:
        stmt = stmt.where(Organization.deleted_at.is_(None))
    rows = db.execute(stmt).all()

    # C3.1 · ONE grouped count for every row, over the LEDGER. This list is
    # unpaginated server-side — the console holds all of it in ORGS_ALL and
    # filters client-side — so a per-org count would be N+1 against the largest
    # table on the platform.
    #
    # MEASURED, not assumed. `ix_audit_logs_org_created` is (org_id, created_at)
    # and this predicate filters the SECOND column, which looks like the wrong
    # order. On PostgreSQL 18 it is not: the planner skip-scans it. Against
    # 1.5M rows over 40 orgs, EXPLAIN (ANALYZE, BUFFERS) gives an INDEX ONLY
    # SCAN, Heap Fetches: 0, Index Searches: 41 — 16ms cold, 11ms warm. No new
    # index, so no migration. That index was added by migration 0054 for the
    # PREVIOUS reader that had to escape this same rollup.
    #
    # ⚠ THAT PLAN DEPENDS ON THE VISIBILITY MAP. An index-only scan needs pages
    # marked all-visible; measured on a freshly bulk-loaded table before VACUUM,
    # the same query falls back to a bitmap heap scan at 227ms and does not
    # improve when warm. Autovacuum keeps this true in normal operation, but a
    # long vacuum stall on a heavy-ingest month is what would make this list
    # slow, and Heap Fetches is the number that would say so.
    #
    # "This month" is decided in UTC, the same clock every other aggregate on
    # this console uses (stats_timeseries, health trends, traffic).
    # ONE now(): two calls could straddle a month boundary between reading the
    # year and reading the month, which is the kind of once-a-month red this
    # repo has already had three of.
    _now = datetime.now(timezone.utc)
    month_start = datetime(_now.year, _now.month, 1, tzinfo=timezone.utc)
    #
    # RLS: audit_logs is ENABLE + FORCE ROW LEVEL SECURITY with org_isolation
    # USING (org_id = current_setting('app.current_org', true)::uuid). No GUC is
    # set here ON PURPOSE — set_org_scope_for_staff scopes to ONE org and is the
    # wrong tool for a cross-org aggregate. This reads every row only because
    # the role in DATABASE_URL is a SUPERUSER, which is exempt from RLS even
    # under FORCE; admin_health.py's grading_status roll-up rests on exactly the
    # same thing. ⚠ Under the confined `foxy_app` role this returns ZERO ROWS
    # rather than erroring, and every meter would read 0 — a silent, reassuring
    # failure on the surface whose job is to be alarming.
    used = {
        row[0]: int(row[1])
        for row in db.execute(
            select(AuditLog.org_id, func.count())
            .where(AuditLog.created_at >= month_start)
            .group_by(AuditLog.org_id)
        ).all()
    }
    return [_list_item(o, used.get(o.id, 0), last) for o, last in rows]


@router.get("/v1/organizations/{org_id}", response_model=OrgDetail)
def get_organization(
    org_id: str,
    staff: StaffUser = Depends(require_platform_role("viewer")),
    db: Session = Depends(get_db),
):
    try:
        oid = uuid.UUID(str(org_id))
    except ValueError:
        raise HTTPException(status_code=422, detail="invalid org id")
    org = db.get(Organization, oid)
    if org is None:
        raise HTTPException(status_code=404, detail="organization not found")

    user_count = db.execute(
        select(func.count()).select_from(User).where(User.org_id == oid)
    ).scalar_one()
    key_count = db.execute(
        select(func.count()).select_from(ApiKey).where(ApiKey.org_id == oid)
    ).scalar_one()

    # Drill into this ONE org's RLS-protected ledger via the deliberate scope
    # helper (correct even under a future non-superuser role).
    set_org_scope_for_staff(db, oid)
    total_logs = db.execute(
        select(func.count()).select_from(AuditLog).where(AuditLog.org_id == oid)
    ).scalar_one()
    breaches = db.execute(
        select(func.count()).select_from(AuditLog)
        .where(AuditLog.org_id == oid, BADGE_BREACH)
    ).scalar_one()
    # #139 · the field OrgDetail inherits from the list row, computed the way
    # the list computes it: MAX(created_at) over this org's audit_logs, NULL
    # for a tenant that has never captured (a real state, not a zero). One
    # bounded scalar under the org scope the two counts above already set -
    # the drill-down was carrying the key and always answering null.
    last_event = db.execute(
        select(func.max(AuditLog.created_at)).where(AuditLog.org_id == oid)
    ).scalar()

    base = _list_item(org, last_event=last_event).model_dump()
    # monthly_log_quota now rides on OrgListItem, so `base` already carries it;
    # passing it again here is a duplicate keyword and a TypeError on every
    # org-detail read.
    return OrgDetail(**base, suspended_reason=org.suspended_reason,
                     user_count=user_count,
                     api_key_count=key_count, total_logs=total_logs, breaches=breaches)


def _load_active_org(db: Session, org_id: str) -> Organization:
    try:
        oid = uuid.UUID(str(org_id))
    except ValueError:
        raise HTTPException(status_code=422, detail="invalid org id")
    org = db.get(Organization, oid)
    if org is None:
        raise HTTPException(status_code=404, detail="organization not found")
    return org


def _load_locked_org(db: Session, org_id: str) -> Organization:
    """`_load_active_org`, holding the row FOR NO KEY UPDATE until this request
    commits (pre-paddle-B rework 2), for the three staff paths that grant access.

    They used to load with ``db.get`` and decide on that copy, so a Paddle webhook
    that upgraded the workspace between the load and the write was overwritten:
    Approve demo's ``approve_demo`` wrote ``free`` and a 7-day window over ``pro``.
    The lock serialises the two, and ``populate_existing`` makes every check below
    it read the row the lock holds, never a copy loaded before it (the same pair as
    ``billing.demo_request_create``). NO KEY, so the staff chain's own insert, which
    references the workspace, is not blocked by it.
    """
    try:
        oid = uuid.UUID(str(org_id))
    except ValueError:
        raise HTTPException(status_code=422, detail="invalid org id")
    org = db.execute(select(Organization).where(Organization.id == oid)
                     .with_for_update(key_share=True)
                     .execution_options(populate_existing=True)).scalar_one_or_none()
    if org is None:
        raise HTTPException(status_code=404, detail="organization not found")
    return org


def _refuse_a_changed_workspace(org: Organization, from_tier: str | None) -> None:
    """Set plan acts on the workspace staff saw, or not at all (rework 2).

    The lock alone does not save the race it closes: when the webhook commits
    first, the lock reads ``pro`` and "free" would still demote a customer who has
    just paid, on a decision made from the console's older view. So the console
    sends the tier it showed, and a different one under the lock is a 409 that
    names the change. Staff who mean to move a paying workspace to free (M3b) do it
    on a view that already says so, and that still works.
    """
    if from_tier is None:
        return
    now = (org.plan_tier or "").strip().lower()
    if now != from_tier.strip().lower():
        raise HTTPException(status_code=409, detail={
            "code": "changed",
            "message": (f"This workspace changed while you were choosing: it is now on "
                        f"{(org.plan_tier or 'no plan').strip().capitalize()}. Reload it and choose again."),
        })


@router.post("/v1/organizations/{org_id}/suspend", dependencies=[Depends(require_step_up_dep)])
def suspend_organization(
    org_id: str,
    body: SuspendRequest,
    request: Request,
    staff: StaffUser = Depends(require_platform_role("operator")),
    db: Session = Depends(get_db),
):
    """Put a staff access-hold on an org (independent of Stripe status)."""
    org = _load_active_org(db, org_id)
    org.suspended = True
    org.suspended_reason = (body.reason or "").strip()[:255] or None
    # G5.1 · ⚠ WHAT THIS MOVED, PRECISELY — one SELECT, not the inserts.
    # notify.broadcast reads every active staff row (an immediate query) and
    # then STAGES one notification each with db.add, whose docstring is "Stage
    # a single notification row (no commit)". The staged rows flush at the
    # commit, inside the chain lock's window, wherever this call sits. So the
    # move takes the SELECT out of the window and nothing else — milliseconds,
    # not minutes. The same correction admin_data.delete_row carries for
    # db.delete: only work that runs IMMEDIATELY moves when you reorder it.
    notify.broadcast(db, "system", f"Org suspended: {org.name}",
                     body=f"{staff.email} suspended {org.name}.", level="warning",
                     pref="notify_system", exclude_id=staff.id,
                     target_type="organization", target_id=str(org.id))
    record_admin_action(db, staff, "org.suspend", target_org_id=org.id,
                        target_type="organization", target_id=str(org.id),
                        detail={"reason": org.suspended_reason}, ip=client_ip(request))
    db.commit()
    return {"status": "suspended", "org_id": str(org.id)}


@router.post("/v1/organizations/{org_id}/enable", dependencies=[Depends(require_step_up_dep)])
def enable_organization(
    org_id: str,
    request: Request,
    staff: StaffUser = Depends(require_platform_role("operator")),
    db: Session = Depends(get_db),
):
    """Lift a staff access-hold."""
    org = _load_active_org(db, org_id)
    org.suspended = False
    org.suspended_reason = None
    record_admin_action(db, staff, "org.enable", target_org_id=org.id,
                        target_type="organization", target_id=str(org.id),
                        ip=client_ip(request))
    db.commit()
    return {"status": "enabled", "org_id": str(org.id)}


#: L38 · #629 · the provider Set plan records a payment reference under (`record_payment` below), which is also the
#: one this console voids (`VOIDABLE_PROVIDER`)
SET_PLAN_PROVIDER = "manual"

#: L33 rework 1 · R2 · Set plan's answer to a payment reference staff voided before
VOIDED_REFERENCE_DETAIL = ("That payment reference belongs to a receipt that was voided. Record the new payment under "
                           "its own reference; nothing was changed.")
#: L38 · #629 · and to one another workspace's receipt already holds, paid or voided
TAKEN_REFERENCE_DETAIL = ("That payment reference is already on another workspace's receipt. Record this payment under "
                          "its own reference; nothing was changed.")


def _refuse_a_taken_reference(db: Session, org: Organization, reference: str | None) -> None:
    """L33 rework 1 · R2, L38 · a reference whose receipt was voided, or that another workspace's receipt holds, is
    refused before anything changes (409). `billing_state.record_payment` keeps one receipt per
    `(provider, provider_ref)` and returns on the row already there, so either one wrote no receipt for this payment.

    Scoped (L38): `invoices` is FORCE RLS, so the read sets `app.current_org` and sees this workspace's row under any
    role. Another workspace's row is invisible to a role without BYPASSRLS whatever the GUC, so when nothing is seen
    the table's global UNIQUE is asked instead: an insert of this reference that conflicts names a row somewhere. The
    insert is inside a savepoint that is always rolled back. A reference this workspace already holds, paid, passes:
    applying the same payment again is one receipt."""
    ref = (reference or "").strip()
    if not ref:
        return
    db.execute(text("SELECT set_config('app.current_org', :oid, true)"), {"oid": str(org.id)})
    row = db.execute(select(Invoice.org_id, Invoice.status)
                     .where(Invoice.provider == SET_PLAN_PROVIDER, Invoice.provider_ref == ref)).first()
    if row is None:
        probe = db.begin_nested()
        try:
            hit = db.execute(pg_insert(Invoice).values(id=uuid.uuid4(), org_id=org.id, provider=SET_PLAN_PROVIDER,
                                                       provider_ref=ref, currency="usd", status="paid")
                             .on_conflict_do_nothing().returning(Invoice.id)).first()
        finally:
            probe.rollback()
        if hit is None:
            raise HTTPException(status_code=409, detail=TAKEN_REFERENCE_DETAIL)
        return
    if row.status == "void":
        raise HTTPException(status_code=409, detail=VOIDED_REFERENCE_DETAIL if row.org_id == org.id
                            else TAKEN_REFERENCE_DETAIL)
    if row.org_id != org.id:
        raise HTTPException(status_code=409, detail=TAKEN_REFERENCE_DETAIL)


@router.post("/v1/organizations/{org_id}/plan", dependencies=[Depends(require_step_up_dep)])
def set_organization_plan(
    org_id: str,
    body: PlanRequest,
    request: Request,
    staff: StaffUser = Depends(require_platform_role("superadmin")),
    db: Session = Depends(get_db),
):
    """Apply a paid or custom contract after sales closes it.

    This is the path a customer who paid OUTSIDE the payment processor arrives
    on — an invoice settled by bank transfer or a payment request — so it has to
    do everything the processor's own webhook does, or the money changes nothing.

    Until M0 it did not. It set the tier, the quota, the trial and the
    subscription status, and left the four evaluation fields alone; and
    ``billing_state.dashboard_lock`` tries ``evaluation_lock`` FIRST. So an org
    whose evaluation window had expired — the single most likely first paying
    customer — was set to ``pro`` by staff and stayed exactly as locked, with
    capture still refused. ``end_evaluation`` is the fix, and it is the same
    helper the Stripe upgrade path calls.

    The row is locked (``_load_locked_org``, rework 2): "free" grants a demo, and
    a grant decided on a copy older than a purchase demoted the payer.
    """
    org = _load_locked_org(db, org_id)
    plan = get_settings().canonical_plan(body.plan)
    if plan not in {"free", "pro", "max", "premium"}:
        raise HTTPException(status_code=422, detail="plan must be free, pro, max, or premium")
    if body.monthly_log_quota is not None and body.monthly_log_quota < 0:
        raise HTTPException(status_code=422, detail="monthly_log_quota cannot be negative")
    _refuse_a_changed_workspace(org, body.from_tier)
    if plan == "free":
        _refuse_a_held_workspace(org)
    _refuse_a_taken_reference(db, org, body.payment_reference)
    org.plan_tier = plan
    org.monthly_log_quota = (
        body.monthly_log_quota
        if body.monthly_log_quota is not None
        else effective_quota(db, plan, get_settings())
    )
    if plan == "free":
        # pre-paddle-B rework 1 · "free" GRANTS: a 7-day demo, approved here and
        # recorded on the action below. Until P2 the trial stamp was the access, so
        # this button opened a workspace; P2 made access a grant and the stamp
        # alone opened nothing, while the console showed "trial ends ..." on a
        # workspace that stayed locked. Staff who pick "free" mean what it always
        # meant, so it now does it, through the same helper as Approve demo.
        billing_state.approve_demo(org)  # grants (#564)
    else:
        # Behaviour-identical to the conditional this replaces. Routed through
        # the helper so "a paid tier has no trial" is stated in ONE place —
        # this path was the only one that got it right, and the two purchase
        # paths that got it wrong now call the same function (register #101).
        billing_state.end_trial(org)
        billing_state.grant_by_staff(org)   # #564: a plan staff set by hand is not card-gated
    org.subscription_status = "active"
    org.past_due_since = None            # no stale clock left behind a staff reactivation
    # Audited on the CUSTOMER trail too. The AdminAction below answers "which
    # staff member did this"; the org's own history still needs to show that its
    # evaluation ended, whoever ended it. No-op when there was no offer.
    billing_state.end_evaluation_audited(db, org, via="staff_activation")
    detail = {"plan": plan, "monthly_log_quota": org.monthly_log_quota}
    if plan == "free":
        detail["approved"] = True
        detail["trial_ends_at"] = org.trial_ends_at.isoformat()
    reference = (body.payment_reference or "").strip()
    if reference:
        # Absent when nothing was typed, rather than present and empty. The audit
        # trail is the only record this payment has; a key holding "" would read
        # as "we looked and there was no reference", which is a different claim.
        detail["payment_reference"] = reference
        # And the customer sees it too (register #94 · M3f). Until now this
        # reference existed only on the AdminAction row — readable by STAFF
        # since M3c, and invisible to the person who actually paid, whose
        # billing page stayed empty. No amount is recorded because this form
        # has none: staff record WHICH payment they saw, not how much it was,
        # and a zero would tell the customer they paid nothing.
        if not billing_state.record_payment(db, org, provider=SET_PLAN_PROVIDER,
                                            reference=reference, status="paid"):
            # L46 · #640 · another workspace's receipt took the reference after the check above (two staff at
            # once): refused as the check refuses it, and nothing of this change is kept (no commit)
            raise HTTPException(status_code=409, detail=TAKEN_REFERENCE_DETAIL)
    record_admin_action(
        db, staff, "org.plan.set", target_org_id=org.id,
        target_type="organization", target_id=str(org.id),
        detail=detail, ip=client_ip(request),
    )
    db.commit()
    return {"status": "updated", "org_id": str(org.id), "plan_tier": plan,
            "monthly_log_quota": org.monthly_log_quota}


# ===================== L33 · D4 (the owner, 2026-10-28; #581) · void a receipt =====================
# `invoices` stays read-only in the data browser (`admin_data._HARD_LOCKED`, #499); a receipt that is wrong (a Set
# plan typed with the wrong reference) or whose payment bounced is voided here instead: superadmin and step-up, as
# Set plan (the action that writes such a receipt), with a required reason, recorded in the staff chain. A receipt
# staff recorded by hand (`provider="manual"`) is voided when it is `paid`. Voiding changes the record only, never
# access: the plan, the grant and the lock are not touched. Every total reads `status == "paid"` (`/v1/revenue`, the
# platform revenue series), so a void row leaves them, as a `refunded` one does (L57 · D1, D2: a Paddle receipt
# refunded in full); the customer's billing page lists each in words.
#
# L57 · D5 (the owner, 2026-11-10; #655) · A PADDLE receipt, `paid` or `refunded`, is voided only when Paddle LIVE does
# not hold its transaction: a test receipt from the sandbox. The route asks Paddle first (`paddle.get_transaction`):
# 404 with `error.code` `not_found` voids it, and the staff chain's `invoice.void` adds `"paddle": "not in live"` and
# Paddle's `meta.request_id` (nothing else from Paddle's answer); 200 refuses it, 409 (the payment is real: a refund
# made in Paddle shows Refunded here); anything else, a 404 without `not_found` included, changes nothing, 502. Only
# when this deployment is on Paddle live with a live key (`paddle.live_key_state`): a 404 under the other environment's
# address or key proves nothing (#680). NO ROW LOCK IS HELD WHILE PADDLE ANSWERS (Amendment 1, a): the receipt is read
# and refused as before, Paddle is asked, then the row is locked and the refusal read again, so a refund webhook for
# the same receipt never waits behind a Paddle call and two presses still void once. A Stripe receipt is refused: the
# processor's record of the payment stands. The list makes no Paddle call: a Paddle row is `voidable` when this
# deployment can ask, and its `note` says the console asks Paddle first.

#: the provider Set plan writes, voided when `paid`
VOIDABLE_PROVIDER = SET_PLAN_PROVIDER
#: L57 · D5 · the processor whose test receipts are voided, after Paddle live says it does not hold them
PADDLE_PROVIDER = "paddle"
PADDLE_VOIDABLE = ("paid", "refunded")
_PROCESSOR_NAMES = {"paddle": "Paddle", "stripe": "Stripe"}
#: a Paddle transaction id, as `_record_paddle_payment` stores it; anything else is never put into a Paddle path
_PADDLE_TXN = re.compile(r"txn_[A-Za-z0-9_]{1,64}")
_NOT_LIVE = {
    "sandbox": "This deployment is on Paddle's sandbox",
    "no_key": "This deployment holds no Paddle key",
    "not_live_key": "This deployment's Paddle key is not a live key",
}
PADDLE_NOTE = "Void asks Paddle live first, and voids only a receipt Paddle live does not hold."
PADDLE_HAS_IT = "Paddle live has this payment, so it is real. Refund it in Paddle and it shows Refunded here."
PADDLE_HAS_IT_REFUNDED = "Paddle live has this payment, so it is real, and its refund already shows here."
PADDLE_NO_ANSWER = "Paddle did not answer, so nothing changed. Try again."


def _void_refusal(inv: Invoice) -> str | None:
    """Why this receipt cannot be voided here, in words, or None."""
    if inv.status == "void":
        return "This receipt is already void."
    if inv.provider == PADDLE_PROVIDER:
        if inv.status not in PADDLE_VOIDABLE:
            return f"Only a paid or refunded Paddle receipt can be voided; this one is {inv.status}."
        state = paddle.live_key_state()
        if state != "live":
            return (f"{_NOT_LIVE.get(state, _NOT_LIVE['sandbox'])}, so it cannot ask Paddle live whether this payment "
                    "is real: refund or correct a real payment in Paddle.")
        if not _PADDLE_TXN.fullmatch(inv.provider_ref or ""):
            return "This receipt names no Paddle transaction, so Paddle cannot be asked about it."
        return None
    if inv.provider != VOIDABLE_PROVIDER:
        name = _PROCESSOR_NAMES.get(inv.provider, inv.provider)
        return (f"This receipt came from {name}, whose own record of the payment stands: refund or correct it in "
                f"{name}. This console voids receipts recorded by hand with Set plan, and Paddle test receipts.")
    if inv.status != "paid":
        return f"Only a paid receipt can be voided; this one is {inv.status}."
    return None


def _ask_paddle_live(reference: str, status: str) -> str:
    """L57 · D5 · may this Paddle receipt be voided? Only when Paddle live answers 404 `not_found` for its transaction:
    returns Paddle's `meta.request_id` ("" when it sent none). Raises the refusal otherwise: 409 when Paddle holds the
    payment, 502 for any other answer or none. Called with no row lock held and no transaction open (rework 1, R2):
    it takes the receipt's values, never the ORM object, whose next attribute read would open one again."""
    try:
        paddle.get_transaction(reference)
    except urllib.error.HTTPError as exc:
        if exc.code == 404 and paddle.error_code(exc) == "not_found":
            return paddle.request_id(exc)
        raise HTTPException(status_code=502, detail=PADDLE_NO_ANSWER)
    except Exception as exc:                        # noqa: BLE001 - a timeout, a refused connection, a body not JSON
        log.warning("paddle: transaction %s not read for a void (%s)", reference, type(exc).__name__)
        raise HTTPException(status_code=502, detail=PADDLE_NO_ANSWER)
    raise HTTPException(status_code=409,
                        detail=PADDLE_HAS_IT_REFUNDED if status == "refunded" else PADDLE_HAS_IT)


class ReceiptRow(BaseModel):
    id: str
    created_at: str | None
    provider: str
    reference: str | None
    amount_cents: int | None
    currency: str
    status: str
    voidable: bool
    #: why it cannot be voided here, when it cannot (the console says it beside the row)
    refusal: str | None = None
    #: L57 · D5 · on a voidable Paddle row: the console asks Paddle live first
    note: str | None = None
    #: from the staff chain, on a row voided here
    void_reason: str | None = None
    voided_at: str | None = None
    voided_by: str | None = None


class VoidRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=300)


@router.get("/v1/organizations/{org_id}/invoices", response_model=list[ReceiptRow])
def org_invoices(
    org_id: str,
    staff: StaffUser = Depends(require_platform_role("viewer")),
    db: Session = Depends(get_db),
):
    """A tenant's receipts, newest first, each with whether this console can void it and, for a voided one, the
    reason, when and by whom (read from the staff chain, which is where the reason lives)."""
    org = _scoped_org(db, org_id)
    rows = db.execute(select(Invoice).where(Invoice.org_id == org.id)
                      .order_by(Invoice.created_at.desc())).scalars().all()
    voids = {}
    if rows:
        for a, email in db.execute(
                select(AdminAction, StaffUser.email).outerjoin(StaffUser, StaffUser.id == AdminAction.staff_user_id)
                .where(AdminAction.action == "invoice.void", AdminAction.target_type == "invoice",
                       AdminAction.target_id.in_([str(r.id) for r in rows]))).all():
            voids[a.target_id] = (a, email)
    out = []
    for r in rows:
        why = _void_refusal(r)
        a, email = voids.get(str(r.id), (None, None))
        out.append(ReceiptRow(
            id=str(r.id), created_at=_iso(r.created_at), provider=r.provider, reference=r.provider_ref,
            amount_cents=r.amount_cents, currency=r.currency, status=r.status, voidable=why is None,
            refusal=why, note=PADDLE_NOTE if why is None and r.provider == PADDLE_PROVIDER else None,
            void_reason=(a.detail or {}).get("reason") if a else None,
            voided_at=_iso(a.created_at) if a else None, voided_by=email))
    return out


@router.post("/v1/organizations/{org_id}/invoices/{invoice_id}/void", dependencies=[Depends(require_step_up_dep)])
def void_invoice(
    org_id: str,
    invoice_id: str,
    body: VoidRequest,
    request: Request,
    staff: StaffUser = Depends(require_platform_role("superadmin")),
    db: Session = Depends(get_db),
):
    """Void one of this tenant's paid, hand-recorded receipts, or (L57 · D5) a Paddle test receipt Paddle live does not
    hold, with a reason, in the staff chain. The row is locked while it is decided, after Paddle has answered, so two
    staff pressing at once void it once and the second is told it is already void."""
    reason = body.reason.strip()
    if not reason:
        raise HTTPException(status_code=422, detail="Give the reason this receipt is void.")
    org = _scoped_org(db, org_id)
    try:
        iid = uuid.UUID(str(invoice_id))
    except ValueError:
        raise HTTPException(status_code=422, detail="invalid invoice id")
    mine = (Invoice.id == iid, Invoice.org_id == org.id)
    inv = db.execute(select(Invoice).where(*mine)).scalar_one_or_none()
    if inv is None:
        raise HTTPException(status_code=404, detail="This workspace has no such receipt.")
    why = _void_refusal(inv)
    if why:
        raise HTTPException(status_code=409, detail=why)
    # L57 · D5 · Amendment 1, a · Paddle is asked with NO row lock held; the lock and the second reading come after.
    # Rework 1 · R2 (Amendment 2) · and with NO transaction open: the read wrote nothing (the staff session's own
    # stamp is committed by `require_staff`), so it is rolled back, and the workspace is scoped again for the locked
    # read (`_scoped_org`: the RLS scope and the role are transaction-local).
    paddle_request = None
    if inv.provider == PADDLE_PROVIDER:
        reference, status = inv.provider_ref, inv.status
        db.rollback()
        paddle_request = _ask_paddle_live(reference, status)
        org = _scoped_org(db, org_id)
    inv = db.execute(select(Invoice).where(*mine)
                     .with_for_update().execution_options(populate_existing=True)).scalar_one_or_none()
    if inv is None:
        raise HTTPException(status_code=404, detail="This workspace has no such receipt.")
    why = _void_refusal(inv)
    if why:
        raise HTTPException(status_code=409, detail=why)
    previous = inv.status
    detail = {"reason": reason, "previous_status": previous, "provider": inv.provider,
              "reference": inv.provider_ref, "amount_cents": inv.amount_cents, "currency": inv.currency}
    if paddle_request is not None:
        detail["paddle"] = "not in live"
        if paddle_request:
            detail["paddle_request_id"] = paddle_request
    inv.status = "void"
    record_admin_action(
        db, staff, "invoice.void", target_org_id=org.id, target_type="invoice", target_id=str(inv.id),
        detail=detail, ip=client_ip(request),
    )
    db.commit()
    return {"status": "void", "invoice_id": str(inv.id)}


# ============================ Org 360 (Phase 1) ============================
# Deep per-tenant read views for the Org 360 sub-page. All viewer-gated; every
# per-org read drills in through set_org_scope_for_staff. NEVER expose secrets
# (no password_hash, no key_hash) — only key_prefix is shown for API keys.


def _scoped_org(db: Session, org_id: str) -> Organization:
    """Load + validate a tenant (superuser), then scope RLS to just that org."""
    org = _load_active_org(db, org_id)
    set_org_scope_for_staff(db, org.id)
    return org


class UsagePoint(BaseModel):
    day: str
    logs: int
    breaches: int
    tokens: int


class PolicySnapshot(BaseModel):
    pii_detection: bool
    prompt_injection: bool
    regulated_data_mode: bool
    max_token_threshold: int
    enforcement_mode: str
    confidence_threshold: str
    notify_on_breach: str
    notify_email: str | None = None
    notify_webhook_url: str | None = None


class OrgOverview(BaseModel):
    id: str
    name: str
    plan_tier: str | None = None
    subscription_status: str | None = None
    suspended: bool = False
    suspended_reason: str | None = None
    deleted: bool = False
    monthly_log_quota: int | None = None
    trial_ends_at: str | None = None
    contact_email: str | None = None
    created_at: str | None = None
    #: As on the list row: `approval_status` says who asked, `access_lock` who is locked.
    approval_status: str | None = None
    access_lock: str | None = None
    ip_allowlist: list[str] = []
    user_count: int = 0
    api_key_count: int = 0
    active_key_count: int = 0
    ledger_height: int = 0
    ledger_head: str | None = None
    total_logs: int = 0
    breaches: int = 0
    last_anchor_status: str | None = None
    last_anchor_at: str | None = None
    usage: list[UsagePoint] = []
    policy: PolicySnapshot | None = None


@router.get("/v1/organizations/{org_id}/overview", response_model=OrgOverview)
def org_overview(
    org_id: str,
    staff: StaffUser = Depends(require_platform_role("viewer")),
    db: Session = Depends(get_db),
    days: int = Query(default=30, ge=1, le=365),
):
    """Full tenant snapshot: profile + quota/trial, usage_daily time-series, ledger
    head + verify counts, latest anchor status, and the org policy snapshot."""
    org = _scoped_org(db, org_id)

    user_count = db.execute(
        select(func.count()).select_from(User).where(User.org_id == org.id)
    ).scalar_one()
    key_count = db.execute(
        select(func.count()).select_from(ApiKey).where(ApiKey.org_id == org.id)
    ).scalar_one()
    active_keys = db.execute(
        select(func.count()).select_from(ApiKey)
        .where(ApiKey.org_id == org.id, ApiKey.status == "active")
    ).scalar_one()
    total_logs = db.execute(
        select(func.count()).select_from(AuditLog).where(AuditLog.org_id == org.id)
    ).scalar_one()
    breaches = db.execute(
        select(func.count()).select_from(AuditLog)
        .where(AuditLog.org_id == org.id, BADGE_BREACH)
    ).scalar_one()

    since = datetime.now(timezone.utc).date() - timedelta(days=days - 1)
    usage = [
        UsagePoint(day=r.day.isoformat(), logs=int(r.logs_count),
                   breaches=int(r.breach_count), tokens=int(r.tokens_sum))
        for r in db.execute(
            select(UsageDaily.day, UsageDaily.logs_count, UsageDaily.breach_count,
                   UsageDaily.tokens_sum)
            .where(UsageDaily.org_id == org.id, UsageDaily.day >= since)
            .order_by(UsageDaily.day.asc())
        ).all()
    ]

    head_hash, last_seq = head_of(db, org.id)
    anchor = latest_anchor(db, org.id)
    anchor_at = (anchor.confirmed_at or anchor.anchored_at) if anchor else None

    pol = db.get(OrgPolicy, org.id)
    policy = None
    if pol is not None:
        policy = PolicySnapshot(
            pii_detection=pol.pii_detection, prompt_injection=pol.prompt_injection,
            regulated_data_mode=pol.regulated_data_mode,
            max_token_threshold=pol.max_token_threshold,
            enforcement_mode=pol.enforcement_mode,
            confidence_threshold=pol.confidence_threshold,
            notify_on_breach=pol.notify_on_breach,
            notify_email=pol.notify_email, notify_webhook_url=pol.notify_webhook_url,
        )

    allowlist = [ip.strip() for ip in (org.ip_allowlist or "").split(",") if ip.strip()]
    return OrgOverview(
        id=str(org.id), name=org.name, plan_tier=org.plan_tier,
        subscription_status=org.subscription_status, suspended=bool(org.suspended),
        suspended_reason=org.suspended_reason, deleted=org.deleted_at is not None,
        monthly_log_quota=org.monthly_log_quota, trial_ends_at=_iso(org.trial_ends_at),
        contact_email=org.contact_email, created_at=_iso(org.created_at),
        approval_status=org.approval_status, access_lock=_access_lock(org),
        ip_allowlist=allowlist, user_count=user_count, api_key_count=key_count,
        active_key_count=active_keys, ledger_height=last_seq, ledger_head=head_hash,
        total_logs=total_logs, breaches=breaches,
        last_anchor_status=(anchor.status if anchor else None),
        last_anchor_at=_iso(anchor_at), usage=usage, policy=policy,
    )


class OrgUser(BaseModel):
    id: str
    email: str
    role: str
    disabled: bool = False
    mfa_enabled: bool = False
    google_linked: bool = False
    created_at: str | None = None


@router.get("/v1/organizations/{org_id}/users", response_model=list[OrgUser])
def org_users(
    org_id: str,
    staff: StaffUser = Depends(require_platform_role("viewer")),
    db: Session = Depends(get_db),
):
    """This tenant's dashboard users. password_hash is never serialized."""
    org = _scoped_org(db, org_id)
    rows = db.execute(
        select(User).where(User.org_id == org.id).order_by(User.created_at.asc())
    ).scalars().all()
    return [
        OrgUser(id=str(u.id), email=u.email, role=u.role, disabled=bool(u.disabled),
                mfa_enabled=bool(u.mfa_enabled), google_linked=u.google_sub is not None,
                created_at=_iso(u.created_at))
        for u in rows
    ]


@router.get("/v1/organizations/{org_id}/profile")
def org_profile(
    org_id: str,
    staff: StaffUser = Depends(require_platform_role("viewer")),
    db: Session = Depends(get_db),
):
    """L66 · this tenant's Company profile, read only, for support: the profile as it stands, whether its history
    recomputes, and its versions newest first (at most 200). Staff never write a declaration."""
    org = _scoped_org(db, org_id)
    history = company_profile.history(db, org.id, limit=200)
    return {"profile": company_profile.session_view(db, org.id), "chain": history["chain"],
            "versions": history["versions"]}


class OrgKey(BaseModel):
    id: str
    name: str
    key_prefix: str
    status: str
    created_at: str | None = None
    last_used_at: str | None = None
    expires_at: str | None = None
    revoked_at: str | None = None


@router.get("/v1/organizations/{org_id}/keys", response_model=list[OrgKey])
def org_keys(
    org_id: str,
    staff: StaffUser = Depends(require_platform_role("viewer")),
    db: Session = Depends(get_db),
):
    """This tenant's SDK API keys. key_hash is never serialized (display prefix only)."""
    org = _scoped_org(db, org_id)
    rows = db.execute(
        select(ApiKey).where(ApiKey.org_id == org.id).order_by(ApiKey.created_at.desc())
    ).scalars().all()
    return [
        OrgKey(id=str(k.id), name=k.name, key_prefix=k.key_prefix, status=k.status,
               created_at=_iso(k.created_at), last_used_at=_iso(k.last_used_at),
               expires_at=_iso(k.expires_at), revoked_at=_iso(k.revoked_at))
        for k in rows
    ]


class LedgerRow(BaseModel):
    seq: int
    event_type: str | None = None
    policy_tag: str | None = None
    agent: str | None = None
    token_count: int | None = None
    grading_status: str | None = None
    breach: bool = False
    chain_hash: str | None = None
    occurred_at: str | None = None
    created_at: str | None = None


class LedgerPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[LedgerRow]


@router.get("/v1/organizations/{org_id}/logs", response_model=LedgerPage)
def org_logs(
    org_id: str,
    staff: StaffUser = Depends(require_platform_role("viewer")),
    db: Session = Depends(get_db),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    breaches_only: bool = False,
):
    """Staff-scoped ledger page (hashes only — no raw prompt/response is stored)."""
    org = _scoped_org(db, org_id)
    where = [AuditLog.org_id == org.id]
    if breaches_only:
        where.append(BADGE_BREACH)
    total = db.execute(
        select(func.count()).select_from(AuditLog).where(*where)
    ).scalar_one()
    rows = db.execute(
        select(AuditLog).where(*where)
        .order_by(AuditLog.seq.desc()).limit(limit).offset(offset)
    ).scalars().all()
    items = [
        LedgerRow(
            seq=r.seq, event_type=r.event_type, policy_tag=r.policy_tag, agent=r.agent,
            token_count=r.token_count, grading_status=r.grading_status,
            breach=verdicts.is_breach(r.gemini_verdict, r.event_type),   # L33 · #619 · the badge's rule

            chain_hash=r.chain_hash, occurred_at=_iso(r.occurred_at),
            created_at=_iso(r.created_at),
        )
        for r in rows
    ]
    return LedgerPage(total=total, limit=limit, offset=offset, items=items)


class OrgVerify(BaseModel):
    ok: bool
    detail: str
    first_broken_seq: int | None = None
    count: int = 0
    ledger_head: str | None = None
    last_seq: int = 0
    last_anchor_status: str | None = None
    last_anchor_at: str | None = None


@router.get("/v1/organizations/{org_id}/verify", response_model=OrgVerify)
def org_verify(
    org_id: str,
    staff: StaffUser = Depends(require_platform_role("viewer")),
    db: Session = Depends(get_db),
):
    """One-click integrity recompute for this tenant's ledger (reuses verify_chain)."""
    org = _scoped_org(db, org_id)
    ok, first_broken, detail = verify_chain(db, org.id)
    head_hash, last_seq = head_of(db, org.id)
    total = db.execute(
        select(func.count()).select_from(AuditLog).where(AuditLog.org_id == org.id)
    ).scalar_one()
    anchor = latest_anchor(db, org.id)
    anchor_at = (anchor.confirmed_at or anchor.anchored_at) if anchor else None
    return OrgVerify(
        ok=bool(ok) if ok is not None else False,
        detail=detail,          # #547 · a skipped check says so in its own words; no route takes a window
        first_broken_seq=first_broken, count=total,
        ledger_head=head_hash, last_seq=last_seq,
        last_anchor_status=(anchor.status if anchor else None),
        last_anchor_at=_iso(anchor_at),
    )


class BreachRow(BaseModel):
    seq: int
    policy_tag: str | None = None
    agent: str | None = None
    grading_status: str | None = None
    verdict: dict | None = None
    occurred_at: str | None = None
    created_at: str | None = None


class BreachPage(BaseModel):
    total: int
    limit: int
    offset: int
    items: list[BreachRow]


@router.get("/v1/organizations/{org_id}/breaches", response_model=BreachPage)
def org_breaches(
    org_id: str,
    staff: StaffUser = Depends(require_platform_role("viewer")),
    db: Session = Depends(get_db),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
):
    """Policy breaches for this tenant (over audit_logs.gemini_verdict)."""
    org = _scoped_org(db, org_id)
    total = db.execute(
        select(func.count()).select_from(AuditLog)
        .where(AuditLog.org_id == org.id, BADGE_BREACH)
    ).scalar_one()
    rows = db.execute(
        select(AuditLog).where(AuditLog.org_id == org.id, BADGE_BREACH)
        .order_by(AuditLog.seq.desc()).limit(limit).offset(offset)
    ).scalars().all()
    items = [
        BreachRow(seq=r.seq, policy_tag=r.policy_tag, agent=r.agent,
                  grading_status=r.grading_status, verdict=r.gemini_verdict,
                  occurred_at=_iso(r.occurred_at), created_at=_iso(r.created_at))
        for r in rows
    ]
    return BreachPage(total=total, limit=limit, offset=offset, items=items)


# ======================= Org lifecycle actions (Phase 2, audited) =======================
# Writes replacing the old prompt()/confirm() flows. Gated operator (revoke/ip/trial)
# or superadmin (offboard). Every mutation records an admin_actions row in the same txn.


def _norm_allowlist(raw: str) -> list[str]:
    out: list[str] = []
    for part in (raw or "").replace("\n", ",").split(","):
        p = part.strip()
        if not p:
            continue
        try:
            ipaddress.ip_network(p, strict=False)   # accepts a bare IP or a CIDR
        except ValueError:
            raise HTTPException(status_code=422, detail=f"invalid IP or CIDR: {p}")
        out.append(p)
    return out


class IpAllowlistBody(BaseModel):
    entries: list[str] | None = None
    raw: str | None = None


@router.get("/v1/organizations/{org_id}/ip-allowlist")
def get_ip_allowlist(
    org_id: str,
    staff: StaffUser = Depends(require_platform_role("viewer")),
    db: Session = Depends(get_db),
):
    org = _load_active_org(db, org_id)
    entries = [ip.strip() for ip in (org.ip_allowlist or "").split(",") if ip.strip()]
    return {"org_id": str(org.id), "entries": entries}


@router.put("/v1/organizations/{org_id}/ip-allowlist", dependencies=[Depends(require_step_up_dep)])
def put_ip_allowlist(
    org_id: str,
    body: IpAllowlistBody,
    request: Request,
    staff: StaffUser = Depends(require_platform_role("operator")),
    db: Session = Depends(get_db),
):
    """Replace the org's dashboard IP allow-list (empty clears it → no restriction)."""
    org = _load_active_org(db, org_id)
    raw = body.raw if body.raw is not None else ",".join(body.entries or [])
    entries = _norm_allowlist(raw)
    org.ip_allowlist = ",".join(entries) if entries else None
    record_admin_action(db, staff, "org.ip_allowlist.set", target_org_id=org.id,
                        target_type="organization", target_id=str(org.id),
                        detail={"count": len(entries)}, ip=client_ip(request))
    db.commit()
    return {"status": "updated", "entries": entries}


@router.post("/v1/organizations/{org_id}/keys/{key_id}/revoke", dependencies=[Depends(require_step_up_dep)])
def revoke_key(
    org_id: str,
    key_id: str,
    request: Request,
    staff: StaffUser = Depends(require_platform_role("operator")),
    db: Session = Depends(get_db),
):
    """Revoke one of an org's SDK API keys (idempotent)."""
    org = _load_active_org(db, org_id)
    try:
        kid = uuid.UUID(str(key_id))
    except ValueError:
        raise HTTPException(status_code=422, detail="invalid key id")
    key = db.get(ApiKey, kid)
    if key is None or key.org_id != org.id:
        raise HTTPException(status_code=404, detail="api key not found for this organization")
    if key.status == "revoked":
        return {"status": "already_revoked", "key_id": str(key.id)}
    key.status = "revoked"
    key.revoked_at = datetime.now(timezone.utc)
    record_admin_action(db, staff, "org.key.revoke", target_org_id=org.id,
                        target_type="api_key", target_id=str(key.id),
                        detail={"name": key.name}, ip=client_ip(request))
    db.commit()
    return {"status": "revoked", "key_id": str(key.id)}


class TrialBody(BaseModel):
    days: int


@router.post("/v1/organizations/{org_id}/trial", dependencies=[Depends(require_step_up_dep)])
def extend_trial(
    org_id: str,
    body: TrialBody,
    request: Request,
    staff: StaffUser = Depends(require_platform_role("operator")),
    db: Session = Depends(get_db),
):
    """Extend (or shorten, with a negative value) a tenant's comp/trial window.

    ON A LOCKED WORKSPACE IT GRANTS (pre-paddle-B rework 1). Since P2 a stamp opens
    nothing by itself, only a grant does, so extending a workspace nobody approved
    moved a date the rule ignores while the console showed "trial ends ...". It now
    approves the workspace with a window of ``days`` from now, through
    ``approve_demo``, and the action records ``approved``. Shortening one is refused:
    there is no window to shorten, and approving with a date already past would
    open nothing.

    AN OPEN-ENDED GRANT STAYS OPEN-ENDED (rework 2). An approved free workspace with
    no window (``scripts/seed_org.py`` makes them) has no end to extend, and writing
    ``now + days`` would give it one: "extend" would close it on that date. That is a
    409 ``open_ended``, and the console says so before Apply. The row is locked
    (``_load_locked_org``) and every check reads it under the lock.
    """
    if body.days == 0 or abs(body.days) > 3650:
        raise HTTPException(status_code=422, detail="days must be a non-zero value within +/-3650")
    org = _load_locked_org(db, org_id)
    now = datetime.now(timezone.utc)
    granted = billing_state.awaiting_approval(org)
    if (not granted and billing_state.is_free_tier(org) and org.trial_ends_at is None
            and (org.approval_status or "").strip().lower() == "approved"):
        raise HTTPException(status_code=409, detail={
            "code": "open_ended",
            "message": "This workspace's access has no end date, so there is no trial to extend or shorten.",
        })
    if granted:
        if body.days < 0:
            raise HTTPException(status_code=409, detail={
                "code": "not_open",
                "message": "Nobody has opened this workspace, so it has no trial to shorten.",
            })
        _refuse_a_held_workspace(org)
        billing_state.approve_demo(org, now, days=body.days)
        new_end = org.trial_ends_at
    else:
        base = org.trial_ends_at if (org.trial_ends_at and org.trial_ends_at > now) else now
        new_end = base + timedelta(days=body.days)
        org.trial_ends_at = new_end
    detail = {"days": body.days, "trial_ends_at": new_end.isoformat()}
    if granted:
        detail["approved"] = True
    record_admin_action(db, staff, "org.trial.extend", target_org_id=org.id,
                        target_type="organization", target_id=str(org.id),
                        detail=detail, ip=client_ip(request))
    db.commit()
    return {"status": "updated", "trial_ends_at": new_end.isoformat(), "approved": granted}


@router.post("/v1/organizations/{org_id}/approve", dependencies=[Depends(require_step_up_dep)])
def approve_organization(
    org_id: str,
    request: Request,
    staff: StaffUser = Depends(require_platform_role("operator")),
    db: Session = Depends(get_db),
):
    """Approve a pending demo workspace and start its 7 days (M4a · register #94's sibling).

    Shipped in the same phase as the pending state on purpose. A state a signup
    can enter and nothing can leave is a trap door, and M4c — which builds the
    queue this button belongs to — would otherwise have to be a backend phase in
    disguise. The console can arrive later; the exit must not.

    Refuses anything that is not awaiting approval, rather than quietly stamping
    a fresh trial on it. Since P2 (2026-10-14) that is every free workspace with
    no grant, whether or not anybody pressed Book a demo, so staff can open any
    locked account by hand. ``approve`` on an already-approved org would restart
    the clock (``extend_trial`` is the tool for that), and on a paid one it would
    put a paying customer on a 7-day clock. Both are silent damage, so both are
    a 409.

    A REFUSAL IS NOT EXPRESSED HERE. There is no ``rejected`` value: ``suspend``
    already refuses a workspace, on every auth channel, with its own message and
    its own audit action. Adding a second vocabulary for the same outcome would
    put a new reason string on three surfaces to say a word this one already says.

    The row is locked (``_load_locked_org``, rework 2), so "awaiting approval" is
    read off the row as it is when the grant is written: a purchase that landed
    first makes this a 409, never a 7-day clock over a paid plan.
    """
    org = _load_locked_org(db, org_id)
    _refuse_a_held_workspace(org)
    if not billing_state.awaiting_approval(org):
        raise HTTPException(status_code=409, detail={
            "code": "not_pending",
            "message": "This workspace is not waiting for approval.",
        })
    billing_state.approve_demo(org)
    record_admin_action(db, staff, "org.approve", target_org_id=org.id,
                        target_type="organization", target_id=str(org.id),
                        detail={"trial_ends_at": org.trial_ends_at.isoformat()},
                        ip=client_ip(request))
    db.commit()
    return {"status": "approved", "org_id": str(org.id),
            "trial_ends_at": org.trial_ends_at.isoformat()}


@router.post("/v1/organizations/{org_id}/offboard", dependencies=[Depends(require_step_up_dep)])
def offboard_organization(
    org_id: str,
    request: Request,
    staff: StaffUser = Depends(require_platform_role("superadmin")),
    db: Session = Depends(get_db),
):
    """Soft-delete a tenant: mark deleted, hold access, and revoke every live key.
    Does not hard-delete — the org stays auditable via ?include_deleted until
    the worker's `usage.purge_deleted_workspaces` removes it, 30 days after
    deleted_at (#23); this action's own admin_actions row outlives that."""
    org = _load_active_org(db, org_id)
    if org.deleted_at is not None:
        return {"status": "already_offboarded", "org_id": str(org.id)}
    now = datetime.now(timezone.utc)
    org.deleted_at = now
    org.suspended = True
    org.suspended_reason = org.suspended_reason or "offboarded"
    keys = db.execute(
        select(ApiKey).where(ApiKey.org_id == org.id, ApiKey.status == "active")
    ).scalars().all()
    for k in keys:
        k.status = "revoked"
        k.revoked_at = now
    # G5.1 · the SELECT runs before the record, as in suspend_organization —
    # see the note there for what that does and does not move.
    notify.broadcast(db, "system", f"Org offboarded: {org.name}",
                     body=f"{staff.email} offboarded {org.name} ({len(keys)} keys revoked).",
                     level="warning", pref="notify_system", exclude_id=staff.id,
                     target_type="organization", target_id=str(org.id))
    record_admin_action(db, staff, "org.offboard", target_org_id=org.id,
                        target_type="organization", target_id=str(org.id),
                        detail={"keys_revoked": len(keys)}, ip=client_ip(request))
    db.commit()
    return {"status": "offboarded", "org_id": str(org.id), "keys_revoked": len(keys)}
