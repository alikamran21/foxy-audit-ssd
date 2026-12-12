"""Generate staff notifications from REAL events (Phase D).

Rows are STAGED in the same transaction as the source mutation — the caller commits them
together, mirroring admin_audit.record_admin_action. Recipient preferences (notify_broadcasts /
notify_targeted / notify_system, default on) are honoured, so a staff member never gets a kind of
notification they turned off. Never fabricate: only call these from a real event handler.
"""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import StaffNotification, StaffUser


def _wants(staff: StaffUser, pref_key: str) -> bool:
    prefs = staff.preferences or {}
    return prefs.get(pref_key, True) is not False        # default on


def notify(db: Session, staff_user_id, kind: str, title: str, *, body: str | None = None,
           level: str = "info", target_type: str | None = None, target_id: str | None = None) -> None:
    """Stage a single notification row (no commit)."""
    db.add(StaffNotification(
        staff_user_id=staff_user_id, kind=kind, title=title, body=body, level=level,
        target_type=target_type, target_id=target_id))


def notify_staff(db: Session, staff: StaffUser, kind: str, title: str, *,
                 pref: str = "notify_targeted", **kw) -> None:
    """Notify one staff member (a StaffUser) if their preference allows the kind."""
    if _wants(staff, pref):
        notify(db, staff.id, kind, title, **kw)


def broadcast(db: Session, kind: str, title: str, *, pref: str = "notify_broadcasts",
              exclude_id=None, **kw) -> None:
    """Fan out to every ACTIVE staff member who wants this kind (one row each → per-staff read)."""
    staff = db.execute(
        select(StaffUser).where(StaffUser.disabled.is_(False))).scalars().all()
    for s in staff:
        if exclude_id is not None and s.id == exclude_id:
            continue
        if _wants(s, pref):
            notify(db, s.id, kind, title, **kw)


def alert_operators_once(db: Session, alert_email: str, *, marker: str, key: str, title: str, body: str,
                         preheader: str, subject: str, target_type: str, announce=None) -> bool:
    """#586 · THE OPERATOR ALERT, ONCE PER INCIDENT: what the staff chain's break, a missed backup and an anchoring
    stall each wrote by hand. The incident's identity is `key`, held in the durable `ops.` marker `marker`
    (platform_config): when the marker already holds it, nothing happens. Otherwise a critical "system" notice goes
    to every staff member who wants one, the marker is written in the SAME commit (so a later pass or a restarted
    worker does not page again, and the marker exists even when no staff member wants the notice), and then the
    ALERT_EMAIL message goes out when one is configured. Each caller keeps its own words, and its log line as
    `announce`, which runs FIRST (code review): a notice or a commit that fails must not take the worker log's record
    of the incident with it. Commits; returns True iff it alerted."""
    from . import email, email_templates as et
    from .platform_config import get_marker, set_marker
    if get_marker(db, marker) == key:
        return False
    if announce is not None:
        announce()
    broadcast(db, "system", title, body=body, level="critical", pref="notify_system",
              target_type=target_type, target_id=key)
    set_marker(db, marker, key)
    db.commit()
    if alert_email:
        html, plain = et.layout(title=title, preheader=preheader, blocks=[et.paragraph(body)],
                                surface="staff", variant="compact")
        email.send_email(to=alert_email, subject=subject, html=html, text=plain)
    return True
