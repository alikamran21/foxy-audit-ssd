"""L55 · Live proof's tenth item: staff access shown to the customer (f5-live-proof.md, section 6.1, 2 and
Amendment 3, 9).

A workspace sees what Foxy staff changed in it: the staff actions recorded in `admin_actions` (every state-changing
staff action, hash-chained) whose `target_org_id` is the workspace, newest first. Each is shown as "Foxy staff
(<role>)", what was changed, what it touched and when. Never the address (`ip`), the staff member's id, name or email,
the row it touched (`target_id`) or `detail` (a typed reason, a key's name, a deleted row's whole snapshot).

Which actions are listed is written out here, not inferred: `LISTED` gives each its words, `NOT_LISTED` (and
`NOT_LISTED_PREFIXES`) says why the rest are not. `tests/test_l55_staff_access_scan.py` reads every
`record_admin_action` call in `app/` and fails on an action that is in neither, so a new staff action cannot go
unlisted, or listed, without a decision.

The role is the role the staff member held when they acted (D3), read from the staff chain: the newest `staff.role`
row before the action (its `to`), else the earliest after it (its `from`, the role held up to that change), else the
`staff.create` row that made the account (its `platform_role`, matched by the account's email). Where the record does
not reach back (`admin_actions` keeps 365 days) or never held it, the role is None and the words are "Foxy staff":
never today's role, never a guess.

Only changes are recorded, never views (a staff read writes no row). The data browser records the workspace for the
three of its tables that are a workspace's (`users`, `org_policies`, `usage_daily`) since L55 (D4); its edits before
that carry none and are not listed.
"""

from __future__ import annotations

from datetime import datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .models import AdminAction, StaffUser

#: action -> (what was changed, what it touched), in the customer's words.
LISTED: dict[str, tuple[str, str]] = {
    "org.approve": ("Approved the workspace's demo", "workspace"),
    "org.trial.extend": ("Extended the workspace's trial", "workspace"),
    "org.plan.set": ("Set the workspace's plan", "workspace"),
    "org.suspend": ("Suspended the workspace", "workspace"),
    "org.enable": ("Lifted the workspace's suspension", "workspace"),
    "org.offboard": ("Offboarded the workspace", "workspace"),
    "org.ip_allowlist.set": ("Changed the IP allow-list", "workspace"),
    "org.key.revoke": ("Revoked an API key", "API key"),
    "invoice.void": ("Voided a receipt", "receipt"),
    "grading.requeue": ("Sent a record back for grading", "ledger record"),
    "anchor.reanchor": ("Anchored the chain again", "chain"),
    "stripe.replay": ("Replayed a payment event", "payment event"),
    "payment.replay": ("Replayed a payment event", "payment event"),
    "data.edit.users": ("Changed a member's role or access", "member"),
    "data.edit.org_policies": ("Changed the policy's settings", "policy"),
    "data.edit.usage_daily": ("Corrected a daily usage count", "usage record"),
    "data.delete.usage_daily": ("Removed a daily usage count", "usage record"),
}

#: action -> why it is not shown to a workspace.
NOT_LISTED: dict[str, str] = {
    "alert.ack": "acknowledges a staff alert; it changes nothing in the workspace",
    "lead.status": "a pre-sales lead's record, not the workspace",
    "config.update": "platform-wide settings",
    "broadcast.create": "a platform-wide announcement",
    "announcement.deactivate": "a platform-wide announcement",
    "evaluation_campaign.create": "a platform-wide evaluation offer",
    "evaluation_campaign.revoke": "a platform-wide evaluation offer",
    "inbox.claim": "the staff inbox of sales leads",
    "inbox.release": "the staff inbox of sales leads",
    "inbox.reply": "the staff inbox of sales leads",
    "notifications.email_resend": "a platform-wide resend of failed emails, naming no workspace",
    "notifications.email_force_send": "a platform-wide send of undeliverable emails, naming no workspace",
    "notifications.email_force_send_result": "a platform-wide send of undeliverable emails, naming no workspace",
    "data.edit.marketing_leads": "a pre-sales lead's record, not the workspace",
    "data.delete.marketing_leads": "a pre-sales lead's record, not the workspace",
    "internship.download": "an internship applicant's file, not a workspace's",
    "internship.delete": "an internship applicant's application, not a workspace's",
}

#: prefix -> why no action under it is shown.
NOT_LISTED_PREFIXES: dict[str, str] = {
    "staff.": "a staff account's own sign-in, settings or administration",
}

#: The data browser's tables that are a workspace's: its edits and deletes record `target_org_id` (D4).
DATA_BROWSER_WORKSPACE_TABLES = ("users", "org_policies", "usage_daily")

PAGE_MAX = 100


def is_listed(action: str) -> bool:
    return action in LISTED


def is_classified(action: str) -> bool:
    return action in LISTED or action in NOT_LISTED or action.startswith(tuple(NOT_LISTED_PREFIXES))


def _role_books(db: Session, staff_ids) -> tuple[dict, dict, list]:
    """Rework 1 (R4) · what `role_at` reads, for every staff member of one page, in three statements: each one's
    `staff.role` rows (oldest first), each one's email, and the `staff.create` rows for those emails (newest first).
    A lookup per listed item ran two or three statements, and the `staff.create` fallback read every such row each
    time."""
    ids = sorted({str(i) for i in staff_ids if i is not None})
    if not ids:
        return {}, {}, []
    changes: dict[str, list] = {i: [] for i in ids}
    for target_id, created_at, detail in db.execute(
            select(AdminAction.target_id, AdminAction.created_at, AdminAction.detail)
            .where(AdminAction.action == "staff.role", AdminAction.target_id.in_(ids))
            .order_by(AdminAction.created_at.asc())):
        changes[target_id].append((created_at, detail))
    emails = {str(i): e.lower() for i, e in db.execute(
        select(StaffUser.id, StaffUser.email).where(StaffUser.id.in_(ids))) if e}
    creates = list(db.execute(
        select(AdminAction.created_at, AdminAction.detail)
        .where(AdminAction.action == "staff.create",
               func.lower(AdminAction.detail["email"].astext).in_(sorted(set(emails.values()))))
        .order_by(AdminAction.created_at.desc()))) if emails else []
    return changes, emails, creates


def role_at(books: tuple[dict, dict, list], staff_user_id, at: datetime) -> str | None:
    """The role `staff_user_id` held at `at`, from the staff chain only (see the module docstring) as `_role_books`
    read it; None where the record does not say."""
    changes, emails, creates = books
    rows = changes.get(str(staff_user_id), [])
    before = [d for t, d in rows if t <= at]
    if before and isinstance(before[-1], dict) and before[-1].get("to"):
        return str(before[-1]["to"])
    after = [d for t, d in rows if t > at]
    if after and isinstance(after[0], dict) and after[0].get("from"):
        return str(after[0]["from"])
    email = emails.get(str(staff_user_id))
    if not email:
        return None
    for created_at, detail in creates:
        if created_at <= at and isinstance(detail, dict) and str(detail.get("email", "")).lower() == email \
                and detail.get("platform_role"):
            return str(detail["platform_role"])
    return None


def staff_access(db: Session, org_id, *, limit: int = 30, page: int = 1) -> dict:
    """The workspace's listed staff actions, newest first, paged, with the time the record starts (the oldest staff
    action kept, platform-wide)."""
    limit = max(1, min(int(limit), PAGE_MAX))
    page = max(1, int(page))
    where = (AdminAction.target_org_id == org_id, AdminAction.action.in_(tuple(LISTED)))
    total = db.execute(select(func.count()).select_from(AdminAction).where(*where)).scalar_one()
    rows = db.execute(select(AdminAction.action, AdminAction.staff_user_id, AdminAction.created_at).where(*where)
                      .order_by(AdminAction.created_at.desc()).offset((page - 1) * limit).limit(limit)).all()
    starts = db.execute(select(func.min(AdminAction.created_at))).scalar()
    books = _role_books(db, (staff_user_id for _, staff_user_id, _ in rows))
    items = []
    for action, staff_user_id, created_at in rows:
        role = role_at(books, staff_user_id, created_at)
        what, target = LISTED[action]
        items.append({"who": f"Foxy staff ({role})" if role else "Foxy staff", "role": role, "action": action,
                      "what": what, "target": target, "at": _iso(created_at)})
    return {"items": items, "total": int(total), "page": page, "limit": limit, "record_starts": _iso(starts),
            "shows": "changes"}


def _iso(value: datetime | None) -> str | None:
    from .proof import shown_time
    return shown_time(value)
