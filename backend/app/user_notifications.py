"""Per-user notification emails (Phase D-S — Settings → Notifications toggles).

Makes the three dashboard notification preferences real. Each sender is gated on
the recipient's own ``users.preferences`` bag, with defaults matching the
Settings UI's initial checkbox states:

* ``notify_breach_alerts`` (default ON) — one email per graded breach to every
  opted-in org member. Only when the ORG's policy asks for immediate breach
  notice (``org_policies.notify_on_breach``, modulated by ``enforcement_mode``
  — the same rule the org-level notice uses, imported from
  :mod:`org_notifications` so the two cannot drift): a tenant that turned breach
  notifications off must not be overridden by a per-user default. Deduped
  against the org-level address in ``worker._notify_breach`` so no address gets
  the same breach twice.
* ``notify_weekly_digest`` (default ON) — Mondays, a summary of the just
  completed ISO week. Sent at most once per org per week via a ``notifications``
  marker row (kind='digest', target_id='YYYY-Www') that doubles as the in-app
  notification. Orgs with no activity that week are skipped — an all-zeros
  email is noise, not news.
* ``notify_key_rotation_reminders`` (default OFF — opt-in) — admins only, when
  an active API key is older than 90 days, at most once per 30 days per org.

Numbers come from ``audit_logs`` — the append-only source of truth — NOT from
the ``usage_daily`` rollup: that rollup recomputes on a rolling 48-hour window,
so rows older than ~2 days hold only a partial-day count. Reading it for a past
week would email understated figures, and a wrong number in a compliance email
is worse than no email.

Emails are content-blind (counts, seq, risk, reason — never prompt/response
text) and rendered through email_templates, which escapes at every boundary.

Threading: the breach fan-out is QUEUED by grading and sent from this module's
own thread, so a slow mail provider can never stall the grading batch (which
would starve the worker heartbeat) — and no DB transaction is held open across
a network send. That queue is filled and drained by the WORKER process, in one
process. Nothing a ROUTER produces may use one (#398): the routers run in the
API container and this module's thread in the worker's, so a `queue.Queue`
filled by a sign-in was never read — the new-device alert sat in memory, and
the e-mail was never sent from the deployed topology. A sign-in now stages a
durable marker row (`notifications` / `staff_notifications`, `target_type`
`email_pending`) and the sweeps here send from it and flip it.

Runs under a BYPASSRLS role (like app/usage.py) so the cross-org queries see
every tenant; suspended and soft-deleted orgs are skipped.
"""

from __future__ import annotations

import logging
import queue
import time
import uuid
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import and_, exists, func, or_, select, text, update
from sqlalchemy.orm import Session, aliased

from . import billing_state, email as email_mod, email_templates as et, org_notifications
from .config import get_settings
from .verdicts import BREACH_SQL
from .models import (AccountAction, ApiKey, Notification, Organization, OrgPolicy,
                     StaffNotification, StaffSession, StaffUser, User, UserSession)

log = logging.getLogger("foxy.user_notifications")

KEY_ROTATION_MAX_AGE_DAYS = 90
KEY_ROTATION_REMINDER_EVERY_DAYS = 30
# Bounded so a breach storm can never grow memory without limit; overflow is
# logged and dropped (the in-app notification + ledger still record everything).
_BREACH_QUEUE: queue.Queue = queue.Queue(maxsize=2000)

# #398 · the new-device sign-in alert (customer and staff) is a marker row the
# sign-in writes and the worker's sweep sends from — `target_type` walks
# email_pending → email_sent (one e-mail went) or email_failed (one attempt,
# said in the log, never retried: the old queue consumed a failed item too)
# or, since #405, email_undeliverable (there was no mailbox to attempt).
# `target_id` names the session the alert is about; the IP and browser are
# read from that row at send time, so the org-wide in-app row carries neither.
# The customer marker IS an in-app row: `GET /v1/notifications` lists an org's
# rows to every member (per-org read state — the digest, the breach rows and
# #396's per-member rows all work this way), so the workspace sees "<email>
# signed in from an unfamiliar device" and nothing more. Decided, not
# accidental: inside a workspace that is security transparency, and the
# private facts stay in the e-mail.
NEW_DEVICE_KIND = "new_device"
STAFF_NEW_DEVICE_KIND = "staff_new_device"
EMAIL_PENDING = "email_pending"
EMAIL_SENT = "email_sent"
EMAIL_FAILED = "email_failed"
# #405 · the fourth word, and the only TERMINAL one. `email_failed` means "the
# send did not work THIS TIME" — a mail outage, a timeout — and an operator can
# press resend. But a sender also returns "no send happened" when there is
# nobody to send to: the org row is gone, suspended or soft-deleted, or the user
# row is gone or disabled. Those re-fail the instant they are re-staged, so the
# day never cleared from the admin console's card and the operator re-failed it
# forever — indistinguishable from the sixty-second outage the card exists for.
#
# ⚠ THE ALERT IS NOT LOST. The in-app `notifications` row stands and is listed
# to the workspace exactly as before; it is the E-MAIL that cannot be delivered.
# Every surface that says this word has to say that too.
#
# Terminal means the sweep never reads it again and the resend never re-stages
# it. Suspension and soft-deletion CAN be reversed, so "terminal" is about this
# marker, not about the tenant: a sign-in alert delivered days late, after a
# workspace comes back, is noise in the one channel that must stay worth
# reading — and the in-app row already carries the fact.
#
# ⚠ #408 · TERMINAL IS NOT THE SAME AS FINAL, AND THE WORD COVERS BOTH.
# Five causes earn this marker, and they are not one kind of thing:
#
#   the org row is GONE        │ the org is SUSPENDED for billing
#   the org is SOFT-DELETED    │ the user is DISABLED
#   the user row is GONE       │
#   ── final: nobody will    │ ── reversible: the mailbox EXISTS, it is
#      ever exist to e-mail   │    switched off, and a human can act
#
# The DEFAULT is right for both and does not change: an alert five days late,
# after a suspension ends, has lost most of its value and the in-app row is
# already waiting when the user signs in. What was missing is that a human with
# judgement could neither act nor see which case they were looking at.
#
# So the distinction is NOT frozen into a second marker word. Reversibility is
# a property of NOW, not of the instant the sweep ran: an org un-suspended since
# is sendable today, and a word written last Tuesday would still say it is not.
# `forceable_customer_alerts` / `forceable_staff_alerts` below derive it from the
# org and user rows at read time, which is where that truth actually lives — and
# it costs no migration, no sixth word and no change to 0081's index predicate.
EMAIL_UNDELIVERABLE = "email_undeliverable"


def _dashboard_url() -> str:
    return get_settings().dashboard_url


def _wants(user: User, key: str, *, default: bool) -> bool:
    """Per-user pref gate (mirrors app/notify.py._wants for staff)."""
    prefs = user.preferences or {}
    if default:
        return prefs.get(key, True) is not False   # default ON: absent = deliver
    return prefs.get(key) is True                  # default OFF: explicit opt-in


def _org_users(db: Session, org_id) -> list[User]:
    return db.execute(
        select(User).where(User.org_id == org_id, User.disabled.is_(False))
    ).scalars().all()


def _live_orgs(db: Session) -> list[Organization]:
    return db.execute(
        select(Organization).where(
            Organization.suspended.is_(False), Organization.deleted_at.is_(None))
    ).scalars().all()


def _marker_exists(db: Session, org_id, kind: str, target_id: str) -> bool:
    return db.execute(
        select(Notification.id).where(
            Notification.org_id == org_id, Notification.kind == kind,
            Notification.target_id == target_id).limit(1)
    ).first() is not None


def _marker_since(db: Session, org_id, kind: str, since: datetime) -> bool:
    """Any marker of this kind written since `since` (rolling-window dedupe)."""
    return db.execute(
        select(Notification.id).where(
            Notification.org_id == org_id, Notification.kind == kind,
            Notification.created_at >= since).limit(1)
    ).first() is not None


def _drop_marker(db: Session, marker_id) -> None:
    """Undo a marker whose emails all failed, so a later pass can retry."""
    try:
        row = db.get(Notification, marker_id)
        if row is not None:
            db.delete(row)
            db.commit()
    except Exception as exc:                # noqa: BLE001
        db.rollback()
        log.warning("could not roll back notification marker %s: %s", marker_id, exc)


# ── (a) per-user breach alerts — queued by grading, sent by this thread ─────
def enqueue_breach_alert(row, verdict) -> None:
    """Called from worker._grade_one. Copies plain values off the grading row
    (nothing ORM- or session-bound crosses the thread boundary), never blocks
    and never raises into grading."""
    # The kill switch has to stop the ENQUEUE, not just the drain. It gates the
    # thread that consumes this queue (worker.py), so with the switch off,
    # grading kept filling a queue nobody was reading: it reached its cap and
    # then logged "queue full" for every breach from then on. Nothing was lost —
    # the breach is in the ledger regardless — but the switch did not do what it
    # says, and the warnings made the worker log useless.
    if not get_settings().user_notifications_enabled:
        return
    try:
        _BREACH_QUEUE.put_nowait({
            "org_id": str(row["org_id"]),
            "seq": row.get("seq"),
            "risk": verdict.risk_score,
            "reason": (verdict.reason or "")[:200],
        })
    except queue.Full:
        log.warning("breach-alert queue full: dropping alert for org %s seq %s",
                    row.get("org_id"), row.get("seq"))
    except Exception as exc:                # noqa: BLE001 — never break grading
        log.warning("could not queue breach alert: %s", exc)


def drain_breach_alerts(db: Session, *, limit: int = 200) -> int:
    """Send every queued breach alert (up to `limit`). Returns emails sent."""
    sent = 0
    for _ in range(limit):
        try:
            item = _BREACH_QUEUE.get_nowait()
        except queue.Empty:
            break
        try:
            sent += send_breach_alert(db, item)
        except Exception as exc:            # noqa: BLE001 — one alert must not stop the drain
            db.rollback()
            log.warning("breach alert failed for org %s: %s", item.get("org_id"), exc)
    return sent


def send_breach_alert(db: Session, item: dict) -> int:
    """Email each opted-in org member about one graded breach.

    Honors the ORG policy first: if the tenant set breach notifications to
    anything but 'immediate', nobody is emailed — a per-user default must not
    re-enable what the org turned off. The org-level destination is skipped so
    that address is not emailed twice for one breach.

    ``enforcement_mode`` is honored off the same row and by the same rule as the
    org-level notice, so the two paths cannot disagree about one breach: under
    'monitor' this fan-out is suppressed too, and under 'block' a tenant who
    chose batching is delivered to (P5 §A.2). Read at send time, deliberately —
    see the policy re-read note in :mod:`org_notifications`."""
    oid = uuid.UUID(str(item["org_id"]))
    org = db.get(Organization, oid)
    if org is None or org.suspended or org.deleted_at is not None:
        return 0
    policy = db.get(OrgPolicy, oid)
    # No policy row yet = the model's server_defaults ('immediate' / 'flag').
    wants = policy.notify_on_breach if policy is not None else "immediate"
    enforcement = policy.enforcement_mode if policy is not None else "flag"
    if not org_notifications.breach_email_allowed(enforcement, wants):
        return 0
    # #586 · the address the workspace-level notice really goes to (a malformed stored one counts as none). #592 ·
    # not warned about here: the notice that sends to it (`org_notifications.send_breach_notice`) already says so.
    org_level_to = (org_notifications.notify_address(policy, org, warn=False) or "").strip().lower() or None

    recipients = [u.email for u in _org_users(db, oid)
                  if _wants(u, "notify_breach_alerts", default=True)
                  and u.email.strip().lower() != org_level_to]
    if not recipients:
        return 0
    seq, risk, reason = item["seq"], item["risk"], item["reason"]
    # Release the read transaction BEFORE any network send: holding it open
    # across a 10 s email timeout pins the autovacuum horizon on hot tables.
    db.commit()

    html, plain = et.layout(
        title="Policy breach flagged",
        preheader=f"A policy breach was flagged in your audit trail "
                  f"(record #{seq}, risk {risk}).",
        blocks=[
            et.paragraph(f"A policy breach was flagged in your organization's "
                         f"audit trail (record #{seq}, risk {risk})."),
            et.callout(reason, tone="bad"),
            et.muted("You get this email because breach alerts are on in "
                     "Settings → Notifications. Only hashes are stored, "
                     "never the prompt or response."),
        ],
        cta={"label": "Review in dashboard", "url": _dashboard_url()},
        surface="customer",
    )
    sent = 0
    for to in recipients:
        if email_mod.send_email(
                to=to, subject="\U0001f534 Policy breach flagged · Foxy Audit",
                html=html, text=plain):
            sent += 1
    return sent


# ── (a2) new-device sign-in alerts (P3 §3) ──────────────────────────────────
# Deliberately NOT gated on a user preference. A sign-in from an unrecognised
# device is the one notification that tells you your account is being used by
# somebody else; a switch that turns it off is a switch that helps an attacker
# stay quiet. The ops kill switch (user_notifications_enabled) still applies,
# because that exists to stop the mailer, not to configure the product.

_UA_BROWSERS = (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"),
                ("Chrome/", "Chrome"), ("Safari/", "Safari"))
_UA_PLATFORMS = (("Windows NT", "Windows"), ("Android", "Android"),
                 ("iPhone", "iPhone"), ("iPad", "iPad"), ("Mac OS X", "macOS"),
                 ("CrOS", "ChromeOS"), ("Linux", "Linux"))


def describe_device(user_agent: str | None) -> str:
    """'Chrome on Windows' from a user-agent, or the raw string when we cannot
    tell. Never invents a device — an unrecognised agent is shown verbatim so the
    reader can judge it themselves."""
    ua = (user_agent or "").strip()
    if not ua:
        return "an unrecognised device"
    browser = next((name for token, name in _UA_BROWSERS if token in ua), None)
    platform = next((name for token, name in _UA_PLATFORMS if token in ua), None)
    if browser and platform:
        return f"{browser} on {platform}"
    if browser or platform:
        return browser or platform
    return ua[:80]


def stage_new_device_alert(db: Session, *, user_id, org_id, email: str, session_id) -> None:
    """Called from the login path. Writes the durable marker the worker's sweep
    sends from (#398) — a row, never an in-process queue: the route runs in the
    API container and the sweep in the worker's. Never raises into a sign-in —
    an alert that breaks logins is worse than no alert."""
    if not get_settings().user_notifications_enabled:
        return
    try:
        db.add(Notification(
            org_id=org_id, user_id=user_id, kind=NEW_DEVICE_KIND, level="info",
            title="New sign-in from an unfamiliar device",
            body=f"{email} signed in from a device not seen on that account before.",
            target_type=EMAIL_PENDING, target_id=str(session_id)))
        db.commit()
    except Exception as exc:                # noqa: BLE001 — never break a login
        db.rollback()
        log.warning("could not stage new-device alert for user %s: %s", user_id, exc)


def _pending_new_device_query(*, limit: int):
    """The customer sweep's probe. `user_id IS NOT NULL` is not a filter — every
    marker has one — it is what lets Postgres use 0080's partial index: a
    partial index serves only a query that implies its predicate."""
    return (select(Notification)
            .where(Notification.kind == NEW_DEVICE_KIND,
                   Notification.target_type == EMAIL_PENDING,
                   Notification.user_id.is_not(None))
            .order_by(Notification.created_at).limit(limit))


def _pending_staff_markers(db: Session, limit: int) -> list[StaffNotification]:
    return db.execute(
        select(StaffNotification).where(
            StaffNotification.kind == STAFF_NEW_DEVICE_KIND,
            StaffNotification.target_type == EMAIL_PENDING)
        .order_by(StaffNotification.created_at).limit(limit)
    ).scalars().all()




# ── #408 · which terminal markers a human can still act on ────────────────
#
# `email_undeliverable` says "the sweep found no mailbox". Five causes earn it
# (see the constant) and only two are FINAL in the sense an operator cares
# about — the ones where no address exists to type. These two builders answer
# the other question: is there still a mailbox behind this marker TODAY?
#
# Derived, never stored. A workspace un-suspended an hour ago is sendable now,
# and a word written by last Tuesday's sweep would still be saying it is not.
# The count and the override share these builders so the button the console
# offers and the rows the override acts on cannot disagree.
#
# `target_type == EMAIL_UNDELIVERABLE` IMPLIES 0081's partial predicate
# (`target_type IN ('email_failed','email_undeliverable')`), so the index still
# carries the scan and the join is a PK lookup per surviving marker.
def forceable_customer_alerts(stmt):
    """Narrow `stmt` to customer markers whose mailbox still exists.

    The INNER JOINs are the 'row is gone' test — a marker whose org or user has
    been hard-deleted simply does not survive them — and `deleted_at IS NULL`
    is the soft-deletion one. What is left is suspended, disabled, or nothing
    at all (a condition that has since cleared), and all three can be sent."""
    return (stmt
            .join(Organization, Organization.id == Notification.org_id)
            .join(User, User.id == Notification.user_id)
            .where(Notification.kind == NEW_DEVICE_KIND,
                   Notification.target_type == EMAIL_UNDELIVERABLE,
                   Organization.deleted_at.is_(None)))


def forceable_staff_alerts(stmt):
    """The staff twin. A staff account has no org and no soft-deletion, so the
    join alone is the test: the row is there (disabled or not) or it is not."""
    return (stmt
            .join(StaffUser, StaffUser.id == StaffNotification.staff_user_id)
            .where(StaffNotification.kind == STAFF_NEW_DEVICE_KIND,
                   StaffNotification.target_type == EMAIL_UNDELIVERABLE))

def _session_row(db: Session, model, session_id: str | None):
    """The session a marker names, or None when the row is GONE.

    Revocation is a soft flag (`revoked_at`), so `db.get` still returns a revoked
    session and its IP and browser ARE read into the alert — which is what the
    alert is for: telling someone about a sign-in they have just killed. None
    means the row was PURGED (`purge_dead_user_sessions`, retention) or the
    marker's `target_id` is not a UUID; only then does the e-mail read "not
    recorded". (#401 — the earlier wording said revoked, which is not the code.)
    """
    try:
        return db.get(model, uuid.UUID(str(session_id)))
    except (ValueError, TypeError):
        return None


def _flip(db: Session, marker, state: str) -> None:
    try:
        marker.target_type = state
        db.commit()
    except Exception as exc:                # noqa: BLE001 — stays pending; next tick retries
        db.rollback()
        log.warning("could not flip notification marker %s to %s: %s", marker.id, state, exc)


def send_new_device_alerts(db: Session, *, limit: int = 200) -> int:
    """The worker's sweep (#398): e-mail every pending new-device marker, one
    attempt each, and flip it. Returns emails sent. Safe at any frequency — a
    flipped marker is never read again."""
    sent = 0
    for marker in db.execute(_pending_new_device_query(limit=limit)).scalars().all():
        session = _session_row(db, UserSession, marker.target_id)
        item = {"user_id": marker.user_id, "org_id": marker.org_id,
                "ip": session.ip if session else None,
                "user_agent": session.user_agent if session else None,
                # created_at arrives in the SESSION's zone; the e-mail says "UTC"
                "at": marker.created_at.astimezone(timezone.utc).isoformat()}
        try:
            state = send_new_device_alert(db, item)
        except Exception as exc:            # noqa: BLE001 — one alert must not stop the sweep
            db.rollback()
            log.warning("new-device alert failed for user %s: %s", marker.user_id, exc)
            # An exception is a THIS-TIME failure by definition: the sender never
            # reached its verdict, so it must stay retryable (#405).
            state = EMAIL_FAILED
        _flip(db, marker, state)
        sent += state == EMAIL_SENT
    return sent


def send_new_device_alert(db: Session, item: dict, *, force: bool = False) -> str:
    """Attempt one new-device alert. Returns the marker state it earned.

    #405 · it returns the STATE, not a count. The sweep used to read a bare 0
    and write `email_failed`, which collapsed two different facts into one word:
    "the mail server did not take it" and "there is no mailbox to take it". The
    second never succeeds however often it is retried, so the caller has to be
    able to tell them apart, and it cannot do that by counting e-mails.

    * `EMAIL_SENT` — the mailer accepted it.
    * `EMAIL_FAILED` — retryable: the send was attempted and did not work.
    * `EMAIL_UNDELIVERABLE` — terminal: no recipient exists to send to. The org
      is gone, suspended or soft-deleted, or the user is gone or disabled. The
      in-app notification row stands either way; it is the e-mail that stops.

    ⚠ #408 · `force` is an OPERATOR'S OVERRIDE, and it moves exactly two of the
    five refusals: the suspended org and the disabled user — the two where a
    mailbox still exists and a human has decided the alert should go out anyway.
    It can never conjure a recipient, so a missing org row, a missing user row
    and a soft-deleted org still refuse under force: there is no address to send
    to, and a soft-deleted workspace asked to be deleted. Nothing else on the
    automatic path passes `force`, so with it off this function is what it was.
    """
    org = db.get(Organization, uuid.UUID(str(item["org_id"])))
    if org is None or org.deleted_at is not None:
        return EMAIL_UNDELIVERABLE          # final — no override reaches this
    if org.suspended and not force:
        return EMAIL_UNDELIVERABLE          # reversible
    user = db.get(User, uuid.UUID(str(item["user_id"])))
    if user is None:
        return EMAIL_UNDELIVERABLE          # final
    if user.disabled and not force:
        return EMAIL_UNDELIVERABLE          # reversible
    to = user.email

    when = item.get("at") or ""
    try:
        when = datetime.fromisoformat(when).strftime("%d %b %Y at %H:%M UTC")
    except ValueError:
        when = "just now"
    ip = (item.get("ip") or "").strip()
    rows = [("When", when), ("Device", describe_device(item.get("user_agent")))]
    # No geo-IP provider is configured, so there is no location to give. Say that
    # rather than guessing one — a wrong city in a security email is worse than a
    # missing one, and this product does not ship invented data.
    rows.append(("IP address", ip or "not recorded"))
    rows.append(("Approximate location", "not available"))

    # Release the read transaction BEFORE the network send (see send_breach_alert).
    db.commit()

    html, plain = et.layout(
        title="New sign-in to your Foxy Audit account",
        preheader=f"A new device signed in to {to}.",
        blocks=[
            et.paragraph(f"Your Foxy Audit account ({to}) was just signed into from a "
                         f"device we have not seen before."),
            et.info_rows(rows),
            et.callout("If this was you, no action is needed. If it was not, open your "
                       "device list and revoke the session, then change your password.",
                       tone="warn"),
            et.muted("Security alerts like this one cannot be switched off."),
        ],
        cta={"label": "Review your devices", "url": _dashboard_url()},
        surface="customer",
    )
    return EMAIL_SENT if email_mod.send_email(
        to=to, subject="New sign-in to your Foxy Audit account",
        html=html, text=plain) else EMAIL_FAILED


# ── (a3) new-device sign-in alerts for platform STAFF (admin console) ────────
# The staff mirror of (a2), and not preference-gated for the same reason: staff
# hold cross-tenant read access, so an unrecognised sign-in on a staff account is
# the alert that matters most, and a switch that silences it is a switch that
# helps an attacker stay quiet. `user_notifications_enabled` still applies — that
# is an ops kill switch for the mailer, not a product setting.
#
# "New device" is answered from known_devices (login_history.is_new_staff_device,
# #361 — a 12-month device fingerprint; staff_sessions only as the one-time
# fallback for a staff user who predates migration 0077). There is no staff
# LoginEvent.

def stage_staff_device_alert(db: Session, *, staff_user_id, email: str, session_id) -> None:
    """Called from the staff login path. The staff twin of
    `stage_new_device_alert` — a `staff_notifications` row (staff have no org,
    and `notifications.org_id` is NOT NULL). Never raises into a sign-in."""
    if not get_settings().user_notifications_enabled:
        return
    try:
        db.add(StaffNotification(
            staff_user_id=staff_user_id, kind=STAFF_NEW_DEVICE_KIND, level="info",
            title="New sign-in to your staff account from an unfamiliar device",
            body=(f"{email} signed in to the staff console from a device not seen "
                  "on this account before. The details are in the security e-mail."),
            target_type=EMAIL_PENDING, target_id=str(session_id)))
        db.commit()
    except Exception as exc:                # noqa: BLE001 — never break a login
        db.rollback()
        log.warning("could not stage staff new-device alert for staff %s: %s",
                    staff_user_id, exc)


def send_staff_device_alerts(db: Session, *, limit: int = 200) -> int:
    """The worker's sweep for staff markers — see `send_new_device_alerts`."""
    sent = 0
    for marker in _pending_staff_markers(db, limit):
        session = _session_row(db, StaffSession, marker.target_id)
        item = {"staff_user_id": marker.staff_user_id,
                "ip": session.ip if session else None,
                "user_agent": session.user_agent if session else None,
                "at": marker.created_at.astimezone(timezone.utc).isoformat()}
        try:
            state = send_staff_device_alert(db, item)
        except Exception as exc:            # noqa: BLE001 — one alert must not stop the sweep
            db.rollback()
            log.warning("staff new-device alert failed for staff %s: %s",
                        marker.staff_user_id, exc)
            state = EMAIL_FAILED            # an exception is retryable (#405)
        _flip(db, marker, state)
        sent += state == EMAIL_SENT
    return sent


def send_staff_device_alert(db: Session, item: dict, *, force: bool = False) -> str:
    """Email one staff member that their console account was signed into from a
    device we have not seen before. Returns the marker state it earned — the
    staff twin of `send_new_device_alert`, and #405's three words for the same
    reason: a disabled or deleted staff account has no mailbox, and re-staging
    that marker only re-fails it.

    #408 · `force` moves the DISABLED case and only that — the mailbox is still
    there and an operator has decided to send. A staff row that is GONE has no
    address, so it refuses under force too."""
    staff = db.get(StaffUser, uuid.UUID(str(item["staff_user_id"])))
    if staff is None:
        return EMAIL_UNDELIVERABLE          # final — no override reaches this
    if staff.disabled and not force:
        return EMAIL_UNDELIVERABLE          # reversible
    to = staff.email

    when = item.get("at") or ""
    try:
        when = datetime.fromisoformat(when).strftime("%d %b %Y at %H:%M UTC")
    except ValueError:
        when = "just now"
    ip = (item.get("ip") or "").strip()
    # No geo-IP provider is configured, so there is no location to give. Say that
    # rather than guessing one — a wrong city in a security email is worse than a
    # missing one, and this product does not ship invented data.
    rows = [("When", when), ("Device", describe_device(item.get("user_agent"))),
            ("IP address", ip or "not recorded"),
            ("Approximate location", "not available")]

    # Release the read transaction BEFORE the network send (see send_breach_alert).
    db.commit()

    html, plain = et.layout(
        title="New sign-in to your Foxy Audit staff account",
        preheader=f"A new device signed in to the staff console as {to}.",
        blocks=[
            et.paragraph(f"The Foxy Audit staff console was just signed into as {to} "
                         f"from a device we have not seen before."),
            et.info_rows(rows),
            et.callout("If this was you, no action is needed. If it was not, open "
                       "Settings → Devices & sessions in the console, log out "
                       "everywhere, and then change your password.", tone="warn"),
            et.muted("Security alerts like this one cannot be switched off."),
        ],
        cta={"label": "Open the staff console", "url": get_settings().admin_url},
        surface="staff",
    )
    return EMAIL_SENT if email_mod.send_email(
        to=to, subject="New sign-in to your Foxy Audit staff account",
        html=html, text=plain) else EMAIL_FAILED



#: How many markers ONE press of "send anyway" will attempt. The sweep's own
#: limit, and for the same reason: an operator's click must not turn into an
#: unbounded run of network sends inside one HTTP request. What is left over is
#: reported back so the operator can press again rather than be told a half
#: answer.
FORCE_SEND_LIMIT = 200


def force_send_device_alerts(db: Session, *, start: datetime, end: datetime,
                             limit: int = FORCE_SEND_LIMIT) -> dict:
    """#408 · send the terminal markers of one UTC day that a human CAN reach.

    The automatic path is unchanged and stays right: a sign-in alert that has
    waited out a billing suspension is stale, and the in-app row is already in
    the workspace. This is the override for when an operator with the facts
    decides otherwise — the missing piece was not a state, it was the ability
    to act at all.

    ⚠ IT SENDS HERE, IT DOES NOT RE-STAGE. Flipping these back to
    `email_pending` would hand them to a sweep that re-derives the same refusal
    five seconds later — which is precisely the forever-loop #405 closed. The
    override has to carry `force` all the way to the sender, so it does the
    send itself and flips the marker once, from the verdict it actually got.

    ⚠ A FORCED SEND THAT FAILS STAYS TERMINAL. It is tempting to write
    `email_failed` when the mailer refuses, but that word means "the automatic
    path will try again if an operator asks" — and for a suspended workspace it
    never will. A resend button on that row would be a lie. The override is the
    retry, and the marker keeps saying what the sweep would still say.

    Returns `{sent, failed, customer, staff, remaining}` — `customer`/`staff`
    are what each side SENT, `failed` is what the mailer would not take, and
    `remaining` is what the limit left for the next press.
    """
    out = {"sent": 0, "failed": 0, "customer": 0, "staff": 0, "remaining": 0}

    # limit + 1 so "there is more" is a fact, not an inference from a full page.
    customer = db.execute(
        forceable_customer_alerts(select(Notification))
        .where(Notification.created_at >= start, Notification.created_at < end)
        .order_by(Notification.created_at).limit(limit + 1)).scalars().all()
    out["remaining"] += max(0, len(customer) - limit)
    for marker in customer[:limit]:
        session = _session_row(db, UserSession, marker.target_id)
        item = {"user_id": marker.user_id, "org_id": marker.org_id,
                "ip": session.ip if session else None,
                "user_agent": session.user_agent if session else None,
                "at": marker.created_at.astimezone(timezone.utc).isoformat()}
        try:
            state = send_new_device_alert(db, item, force=True)
        except Exception as exc:        # noqa: BLE001 — one alert must not stop the run
            db.rollback()
            log.warning("forced new-device alert failed for user %s: %s",
                        marker.user_id, exc)
            state = EMAIL_UNDELIVERABLE
        _flip(db, marker, EMAIL_SENT if state == EMAIL_SENT else EMAIL_UNDELIVERABLE)
        out["customer"] += state == EMAIL_SENT
        out["failed"] += state != EMAIL_SENT

    staff_markers = db.execute(
        forceable_staff_alerts(select(StaffNotification))
        .where(StaffNotification.created_at >= start,
               StaffNotification.created_at < end)
        .order_by(StaffNotification.created_at).limit(limit + 1)).scalars().all()
    out["remaining"] += max(0, len(staff_markers) - limit)
    for marker in staff_markers[:limit]:
        session = _session_row(db, StaffSession, marker.target_id)
        item = {"staff_user_id": marker.staff_user_id,
                "ip": session.ip if session else None,
                "user_agent": session.user_agent if session else None,
                "at": marker.created_at.astimezone(timezone.utc).isoformat()}
        try:
            state = send_staff_device_alert(db, item, force=True)
        except Exception as exc:        # noqa: BLE001
            db.rollback()
            log.warning("forced staff new-device alert failed for staff %s: %s",
                        marker.staff_user_id, exc)
            state = EMAIL_UNDELIVERABLE
        _flip(db, marker, EMAIL_SENT if state == EMAIL_SENT else EMAIL_UNDELIVERABLE)
        out["staff"] += state == EMAIL_SENT
        out["failed"] += state != EMAIL_SENT

    out["sent"] = out["customer"] + out["staff"]
    return out


# ── (b) weekly digest — Mondays, once per ISO week ──────────────────────────
def _last_completed_week(today: date) -> tuple[str, date, date]:
    """('YYYY-Www', monday, sunday) of the ISO week that just ended."""
    monday_this = today - timedelta(days=today.isoweekday() - 1)
    start = monday_this - timedelta(days=7)
    end = monday_this - timedelta(days=1)
    iso = start.isocalendar()
    return f"{iso[0]}-W{iso[1]:02d}", start, end


_WEEK_TOTALS_SQL = text(
    # Straight from audit_logs (append-only source of truth) — usage_daily's
    # rolling-48h rollup understates any day older than ~2 days.
    # L33 · #619 · D2 · the breach the Breach badge names (`verdicts.BREACH_SQL`): a blocked or redacted row is not one
    f"""
    SELECT count(*)                                                      AS logs,
           coalesce(sum(token_count), 0)                                 AS tokens,
           count(*) FILTER (WHERE {BREACH_SQL}) AS breaches,

           count(*) FILTER (WHERE grading_status = 'graded')              AS graded
      FROM audit_logs
     WHERE org_id = :oid
       AND created_at >= :start
       AND created_at <  :end
    """
)


def send_weekly_digests(db: Session, *, today: date | None = None) -> int:
    """Send each opted-in user a digest of the last completed ISO week.

    Mondays only. Orgs with no events that week are skipped. The marker row
    makes re-runs a no-op; if every email fails the marker is rolled back so a
    later pass retries instead of silently losing the week."""
    today = today or datetime.now(timezone.utc).date()
    if today.isoweekday() != 1:
        return 0
    week_id, start, end = _last_completed_week(today)
    start_ts = datetime(start.year, start.month, start.day, tzinfo=timezone.utc)
    end_ts = start_ts + timedelta(days=7)          # half-open [Mon, next Mon)
    sent = 0
    for org in _live_orgs(db):
        try:
            if _marker_exists(db, org.id, "digest", week_id):
                continue
            recipients = [u.email for u in _org_users(db, org.id)
                          if _wants(u, "notify_weekly_digest", default=True)]
            if not recipients:
                continue
            row = db.execute(_WEEK_TOTALS_SQL,
                             {"oid": org.id, "start": start_ts, "end": end_ts}
                             ).mappings().first()
            logs, tokens = int(row["logs"]), int(row["tokens"])
            breaches, graded = int(row["breaches"]), int(row["graded"])
            if logs == 0:
                continue      # nothing happened — don't mail an all-zeros week
            org_name = org.name          # plain locals: no ORM access after commit
            # Marker (also the in-app notification) committed BEFORE sending, so
            # a crash mid-send cannot double-email this week.
            marker = Notification(
                org_id=org.id, kind="digest", level="info",
                title=f"Weekly digest: {logs:,} events, {breaches:,} breach(es)",
                body=(f"Week {week_id}: {logs:,} events logged · {tokens:,} tokens · "
                      f"{breaches:,} breach(es) flagged · {graded:,} graded."),
                target_type="digest", target_id=week_id)
            db.add(marker)
            db.commit()
            marker_id = marker.id
            status = (et.callout(f"{breaches:,} policy breach(es) were flagged last "
                                 f"week. Review your ledger.", tone="warn")
                      if breaches else
                      et.callout("No policy breaches last week.", tone="ok"))
            html, plain = et.layout(
                title="Your week in review",
                preheader=f"Week {week_id}: {logs:,} events, {breaches:,} breach(es).",
                blocks=[
                    et.paragraph(f"Here's what happened in {org_name}'s audit trail "
                                 f"during week {week_id} ({start.isoformat()} to "
                                 f"{end.isoformat()})."),
                    et.info_rows([
                        ("Events logged", f"{logs:,}"),
                        ("Tokens observed", f"{tokens:,}"),
                        ("Breaches flagged", f"{breaches:,}"),
                        ("Events graded", f"{graded:,}"),
                    ]),
                    status,
                    et.muted("You get this digest because it's on in Settings → "
                             "Notifications. Counts come straight from your "
                             "ledger: only metadata, never content."),
                ],
                cta={"label": "Open dashboard", "url": _dashboard_url()},
                surface="customer",
            )
            ok = 0
            for to in recipients:
                if email_mod.send_email(
                        to=to,
                        subject=f"Your Foxy Audit week: {logs:,} events, "
                                f"{breaches:,} breach(es)",
                        html=html, text=plain):
                    ok += 1
            if ok:
                sent += ok
            else:
                # Provider down / no API key: don't burn the week.
                _drop_marker(db, marker_id)
        except Exception as exc:            # noqa: BLE001 — one org must not stop the sweep
            db.rollback()
            log.warning("weekly digest failed for org %s: %s", org.id, exc)
    return sent


# ── (c) key-rotation reminders — daily check, at most every 30 days ─────────
def send_key_rotation_reminders(db: Session, *, today: date | None = None) -> int:
    """Remind opted-in ADMINS when active API keys are older than 90 days.

    Rolling 30-day dedupe (not a calendar month, which would let a reminder on
    the 31st repeat on the 1st). The marker is written only when someone is
    actually emailed, so an admin who opts in later still gets reminded."""
    today = today or datetime.now(timezone.utc).date()
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(days=KEY_ROTATION_MAX_AGE_DAYS)
    since = now - timedelta(days=KEY_ROTATION_REMINDER_EVERY_DAYS)
    sent = 0
    for org in _live_orgs(db):
        try:
            if _marker_since(db, org.id, "key_rotation", since):
                continue
            stale = db.execute(
                select(ApiKey).where(
                    ApiKey.org_id == org.id, ApiKey.status == "active",
                    ApiKey.created_at < cutoff)
            ).scalars().all()
            rows = [(k.name, f"{(now - k.created_at).days} days old") for k in stale
                    if k.expires_at is None or k.expires_at > now]
            if not rows:
                continue
            admins = [u.email for u in _org_users(db, org.id)
                      if u.role == "admin"
                      and _wants(u, "notify_key_rotation_reminders", default=False)]
            if not admins:
                continue
            org_name = org.name          # plain local: no ORM access after commit
            marker = Notification(
                org_id=org.id, kind="key_rotation", level="warning",
                title=f"{len(rows)} API key(s) older than {KEY_ROTATION_MAX_AGE_DAYS} days",
                body=("Rotating long-lived keys limits the blast radius of a leak. "
                      "Rotate from Access → API keys."),
                target_type="key_rotation", target_id=today.isoformat())
            db.add(marker)
            db.commit()
            marker_id = marker.id
            html, plain = et.layout(
                title="API keys due for rotation",
                preheader=f"{len(rows)} active API key(s) are older than "
                          f"{KEY_ROTATION_MAX_AGE_DAYS} days.",
                blocks=[
                    et.paragraph(f"{len(rows)} active API key(s) in {org_name} are older "
                                 f"than {KEY_ROTATION_MAX_AGE_DAYS} days:"),
                    et.info_rows(rows),
                    et.muted("Rotating long-lived keys limits the blast radius of a "
                             "leak. You get this nudge because key-rotation "
                             "reminders are on in Settings → Notifications."),
                ],
                cta={"label": "Manage API keys", "url": _dashboard_url()},
                surface="customer",
            )
            ok = 0
            for to in admins:
                if email_mod.send_email(
                        to=to,
                        subject=f"⚠️ {len(rows)} API key(s) due for rotation "
                                f"· Foxy Audit",
                        html=html, text=plain):
                    ok += 1
            if ok:
                sent += ok
            else:
                _drop_marker(db, marker_id)
        except Exception as exc:            # noqa: BLE001 — one org must not stop the sweep
            db.rollback()
            log.warning("key-rotation reminder failed for org %s: %s", org.id, exc)
    return sent


# ── (a4) workspace deleted — every member is told (#396) ────────────────────
# Owner decision 2026-09-21: after a workspace is deleted and its subscription
# cancelled, an email goes to EVERY member saying the subscription was
# cancelled, the workspace is in its 30-day reversal window, and a restored
# workspace comes back unsubscribed.
#
# NOT through this module's in-memory queues, and that is the point: the delete
# route runs in the API process and these queues are drained by the WORKER
# process (worker.py starts user_notifications_loop; main.py starts nothing).
# A `queue.Queue` filled in one container is never read in the other. So the
# route stages one org-wide `notifications` row — kind `workspace_deleted`,
# `target_type` `email_pending` — and this sweep, on the short drain tick, does
# the sending: one email per member, a per-user marker row on each success so
# a member is never emailed twice and a failed send is retried next tick, and
# the org-wide marker flips to `email_sent` once every member has one.
#
# Not preference-gated (like the new-device alert): a member who muted product
# updates has not agreed to lose their workspace silently. It runs for a
# DELETED org on purpose — every other sender here skips `deleted_at`, and this
# is the one notice that only exists because of it.
WORKSPACE_DELETED_KIND = "workspace_deleted"     # EMAIL_PENDING / EMAIL_SENT: the #398 block above


def _pending_workspace_deletions(db: Session, limit: int) -> list[Notification]:
    return db.execute(
        select(Notification).where(
            Notification.kind == WORKSPACE_DELETED_KIND,
            Notification.user_id.is_(None),
            Notification.target_type == EMAIL_PENDING,
        ).order_by(Notification.created_at).limit(limit)
    ).scalars().all()


def _emailed_members(db: Session, org_id) -> set:
    return {row[0] for row in db.execute(
        select(Notification.user_id).where(
            Notification.org_id == org_id, Notification.kind == WORKSPACE_DELETED_KIND,
            Notification.user_id.is_not(None), Notification.target_id == str(org_id),
        )).all()}


def _deletion_facts(db: Session, org: Organization) -> dict:
    """What the email states, read from the org and its own account_actions
    rows — the record the route wrote in the same transaction as the delete —
    never guessed."""
    actions = db.execute(
        select(AccountAction).where(
            AccountAction.org_id == org.id,
            AccountAction.action.in_(("account.delete", "billing.subscription_cancel")),
        ).order_by(AccountAction.created_at.desc()).limit(8)
    ).scalars().all()
    deleted_by = next((a.actor_email for a in actions if a.action == "account.delete"), None)
    # processor → result ("cancelled" now, or "already_cancelled" there)
    processors = {}
    for a in actions:
        if a.action == "billing.subscription_cancel" and (a.detail or {}).get("processor"):
            processors.setdefault(a.detail["processor"], a.detail.get("result") or "cancelled")
    purge_days = (next(((a.detail or {}).get("purge_after_days") for a in actions
                        if a.action == "account.delete"), None)
                  or get_settings().workspaces_purge_days)
    deleted_at = (org.deleted_at or datetime.now(timezone.utc)).astimezone(timezone.utc)
    return {
        "deleted_by": deleted_by, "processors": processors, "purge_days": purge_days,
        "deleted_at": deleted_at, "purge_on": deleted_at + timedelta(days=purge_days),
        # A paid tier with no processor id — staff-activated, or an earned
        # Premium — is billed by nobody; there was nothing to cancel and a
        # restore brings the tier back. The email says which case this is.
        "paid_tier": (org.plan_tier or "").strip().lower()
                     if billing_state.on_a_paid_plan(org) else None,
    }


def workspace_deleted_email(org_name: str, facts: dict) -> tuple[str, str]:
    """The honest template. Every sentence is a fact the route recorded."""
    when = facts["deleted_at"].strftime("%d %b %Y at %H:%M UTC")
    purge_on = facts["purge_on"].strftime("%d %b %Y")
    who = facts["deleted_by"] or "an administrator"
    if facts["processors"]:
        parts = []
        for processor, result in sorted(facts["processors"].items()):
            name = processor.capitalize()
            parts.append(f"{name} reported the subscription already cancelled"
                         if result == "already_cancelled"
                         else f"the {name} subscription was cancelled at the time of deletion")
        subscription = " and ".join(parts)
        subscription = subscription[0].upper() + subscription[1:] + ", so no further charges are made."
        restored = ("If the workspace is restored it comes back WITHOUT a "
                    "subscription. The cancellation is not reversed, and a "
                    "plan would have to be chosen again.")
    elif facts["paid_tier"]:
        subscription = (f"This workspace's {facts['paid_tier']} plan was not billed "
                        "through a payment processor, so there was no subscription "
                        "to cancel.")
        restored = (f"If the workspace is restored it comes back on the "
                    f"{facts['paid_tier']} plan, as it was.")
    else:
        subscription = "This workspace had no subscription, so nothing was cancelled."
        restored = "If the workspace is restored it comes back on the free tier, as it was."
    rows = [("Workspace", org_name), ("Deleted by", who), ("When", when),
            ("Data kept until", purge_on)]
    html, plain = et.layout(
        title=f"Your Foxy Audit workspace {org_name} was deleted",
        preheader=f"{org_name} was deleted by {who}; its data is kept until {purge_on}.",
        blocks=[
            et.paragraph(f"The Foxy Audit workspace {org_name}, of which you are a "
                         f"member, was deleted by {who}. Everyone is signed out and "
                         "the workspace no longer accepts SDK writes."),
            et.info_rows(rows),
            et.paragraph(subscription),
            et.callout(f"The workspace and its ledger are kept for {facts['purge_days']} "
                       f"days, until {purge_on}. In that window the deletion can be "
                       "reversed by writing to support@foxyaudit.tech from a member "
                       f"address. After {purge_on} every row is purged and cannot be "
                       "recovered.", tone="warn"),
            et.paragraph(restored),
            et.muted("You are receiving this because you were a member of the "
                     "workspace. Notices about the workspace itself cannot be "
                     "switched off."),
        ],
        surface="customer",
    )
    return html, plain


def workspace_erased_email(org_name: str, erased_on: datetime, kept: list[tuple[str, str]]) -> tuple[str, str, str]:
    """L62 · the erasure mail (`usage._send_erasure_mail`): the subject, html and text. Facts only: the workspace was
    erased on this date; what is kept is each table of `usage.WORKSPACE_PURGE_KEEPS` that held its rows, with the
    reason written there; backups taken before the erasure are not changed by it."""
    day = erased_on.strftime("%d %b %Y")
    subject = f"The data of your Foxy Audit workspace {org_name} was erased"
    if kept:
        rows = [(table.replace("_", " ").capitalize(), reason.split(" (RoPA")[0]) for table, reason in kept]
        kept_blocks = [et.paragraph("These records of the workspace are kept, each for its own reason:"),
                       et.info_rows(rows)]
    else:
        kept_blocks = [et.paragraph("No record of the workspace was kept.")]
    html, plain = et.layout(
        title=subject,
        preheader=f"{org_name} was erased from Foxy Audit's database on {day}.",
        blocks=[
            et.paragraph(f"The Foxy Audit workspace {org_name}, of which you were a member, was deleted. On {day} "
                         "its data was erased from Foxy Audit's database: its ledger, its members and every other "
                         "record it held there. This cannot be undone."),
            *kept_blocks,
            et.paragraph("Backups taken before the erasure are not changed by it. They are deleted when they reach "
                         "the end of their own retention period."),
            et.muted("You are receiving this because you were told of the workspace's deletion. This is the last "
                     "message about it, and your address is not kept."),
        ],
        surface="customer",
    )
    return subject, html, plain


def send_workspace_deleted_notices(db: Session, *, limit: int = 50) -> int:
    """Email every member of every newly deleted workspace. Returns emails sent.
    Safe at any frequency: each member is emailed once, a failed send is
    retried on the next call, and a finished marker is never read again."""
    sent = 0
    for marker in _pending_workspace_deletions(db, limit):
        try:
            org = db.get(Organization, marker.org_id)
            if org is None:
                # purged before the sweep ran: nothing to say and nobody to say it to
                marker.target_type = EMAIL_SENT
                db.commit()
                continue
            facts = _deletion_facts(db, org)
            members = _org_users(db, org.id)
            done = _emailed_members(db, org.id)
            html, plain = workspace_deleted_email(org.name, facts)
            subject = f"Your Foxy Audit workspace {org.name} was deleted"
            # Release the read transaction BEFORE the network sends (see send_breach_alert).
            db.commit()
            for member in members:
                if member.id in done:
                    continue
                if email_mod.send_email(to=member.email, subject=subject, html=html, text=plain):
                    db.add(Notification(
                        org_id=org.id, user_id=member.id, kind=WORKSPACE_DELETED_KIND,
                        level="warning", title=marker.title, body=marker.body,
                        target_type="email", target_id=str(org.id)))
                    db.commit()
                    done.add(member.id)
                    sent += 1
                else:
                    log.warning("workspace-deleted notice not sent to one member of org %s", org.id)
            if all(member.id in done for member in members):
                marker.target_type = EMAIL_SENT
                db.commit()
        except Exception as exc:            # noqa: BLE001 — one org must not stop the sweep
            db.rollback()
            log.warning("workspace-deleted notice failed for org %s: %s", marker.org_id, exc)
    return sent


# ── cutover-security S1 · a refused old-app sign-in with the workspace's SDK key ─────────────────────────────────
#
# D5 refuses the org-key sign-in of a desktop app older than 1.18.0 when it needs the emailed code, and the owner's
# amendment (2026-10-07) keeps a tripwire: at most one email a day to each active admin. The refusal STAGES those
# emails here, one marker per admin (`target_type` `email_pending`, `target_id` the window's start), in the same
# transaction as the window it opens (rework 1 SR4). The route sends nothing.
#
# Rework 2 SR8 · THE SWEEP CAN NEVER STORM. Each marker is CLAIMED before its send: in one short transaction, under
# `FOR UPDATE SKIP LOCKED`, its try is counted (`send_tries`), its claim time written (`claimed_at`) and its next
# turn pushed past `HANDOFF_CLAIM_HOLD` (`next_send_at`); then the send runs outside any transaction. A second worker
# skips the locked row, and after the commit the row is not due, so two drains send it once. The outcome settles it:
# sent (kept: `claimed_at` is then when it went), no mailbox (`email_undeliverable`), or failed, which waits
# `HANDOFF_ALERT_GAPS[k]` before try k+2, up to `HANDOFF_ALERT_TRIES`, then `email_failed`. A send that times out is
# a failed try. A claim that never settled (the worker stopped between the send and the flip) is found by the next
# sweep and closed as `email_failed`, never sent again: a duplicate is worse than a gap the console shows and can
# resend. The probe orders by tries, then age, so failing markers never hide a fresh one, and a tick sends at most
# `limit` (1) of them, so a dead provider holds the shared loop for one send's timeout per tick.
#
# At most one tripwire email per workspace per 24 hours, ACROSS windows: a window does not stage while an email went
# to the workspace in the last 24 hours (a claim closed as stale counts: it may have gone, #485), or one is in flight;
# and it closes the previous window's still-pending, unclaimed markers as `email_failed` when it stages, so an outage
# spanning two windows sends once. The staff resend keeps the same 24 hours for each admin (L17 rework 1): one admin's
# email does not hold another admin's failed marker back.
#
# Rework 2 SR10 · the in-app rows are for the workspace's ADMINS only (`ADMIN_ONLY_KINDS`, read by
# `routers/account`); a marker that ends `email_failed` is counted on the staff console's email-failure card and
# re-staged by its resend, with exactly one more try; and with `user_notifications_enabled` off NOTHING is staged and
# the window stays shut, so the next refusal after the switch comes back opens it.
HANDOFF_REFUSED_KIND = "handoff_refused"
HANDOFF_REFUSED_SUBJECT = "An old desktop app, or someone with your SDK key, tried to sign in"
#: The wait after each failed try; one more try than gaps, then `email_failed` (about 2.6 hours from the first).
HANDOFF_ALERT_GAPS = (timedelta(minutes=1), timedelta(minutes=5), timedelta(minutes=30), timedelta(minutes=120))
HANDOFF_ALERT_TRIES = len(HANDOFF_ALERT_GAPS) + 1
#: How long a claim holds its marker: past one send's timeout (10 s) many times over, so only a claim whose worker
#: stopped outlives it. #485 · two minutes, not ten: the sweep after it closes such a claim, and the console says so.
HANDOFF_CLAIM_HOLD = timedelta(minutes=2)
#: At most one tripwire email per workspace in this long, across windows.
HANDOFF_EMAIL_EVERY = timedelta(hours=24)
#: L55 · Live proof's customer alert: one marker per active admin when one of the workspace's seven checks turns red,
#: and when it is green again (`stage_live_proof_alerts`), sent by the same claim-and-retry sweep.
LIVE_PROOF_KIND = "live_proof"
#: Kinds listed in-app to a workspace's admins only.
ADMIN_ONLY_KINDS = (HANDOFF_REFUSED_KIND, LIVE_PROOF_KIND)


def handoff_email_may_have_gone(now: datetime):
    """A tripwire marker whose email went in the last `HANDOFF_EMAIL_EVERY`, is going now (claimed, not settled), or
    may have gone then (a claim the sweep closed as stale: it keeps its claim time, #485). The 24-hour cap the stage
    keeps, and the staff resend's too.

    L17 rework 1 · a marker whose every try failed sent nothing, but the code before #485 left it its last claim time,
    so read by that time alone every marker that failed in the day before the deploy would shut its workspace's
    tripwire for 24 hours. A failed marker counts while its tries had not run out, or when the sweep closed its claim
    as stale: that close keeps the hold's end (`next_send_at`), which a marker whose tries ran out never has, so a
    claim closed on the last try (a resent marker's only one) still counts. No migration: read by state and tries. One
    case is left for the day after the deploy: a claim the old code closed as stale on its last try kept no hold's end
    either, so it reads as a marker whose tries ran out (the old code left the two the same) and does not count."""
    recent = Notification.claimed_at >= now - HANDOFF_EMAIL_EVERY
    return or_(and_(Notification.target_type == EMAIL_SENT, recent),
               and_(Notification.target_type == EMAIL_PENDING, Notification.claimed_at.is_not(None)),
               and_(Notification.target_type == EMAIL_FAILED, recent,
                    or_(Notification.send_tries < HANDOFF_ALERT_TRIES, Notification.next_send_at.is_not(None))))


def stage_handoff_refused_alerts(db: Session, *, org_id, now: datetime) -> bool:
    """One `email_pending` marker per active admin of the workspace, added to the CALLER's transaction (never
    committed here: the refusal commits it with the window it opens). True when it staged, and only then does the
    caller open the window. False, staging nothing, when user notifications are off, or a tripwire email went to the
    workspace in the last `HANDOFF_EMAIL_EVERY` (a claim closed as stale counts: it may have sent), or one is in
    flight."""
    if not get_settings().user_notifications_enabled:
        return False
    ours = (Notification.org_id == org_id, Notification.kind == HANDOFF_REFUSED_KIND)
    # #485 (i) · the pending markers are held from here to the caller's commit, before anything is read about them:
    # a worker's claim (FOR UPDATE SKIP LOCKED) then passes them by, so none is claimed between the read below and the
    # close after it. Unheld, a marker claimed in between was closed as failed and then settled as sent by its worker,
    # beside this window's email: two emails seconds apart.
    db.execute(select(Notification.id).where(*ours, Notification.target_type == EMAIL_PENDING)
               .order_by(Notification.id).with_for_update())
    # #485 (ii) · a claim the sweep closed as stale may have sent its email: counted as one.
    busy = db.execute(select(Notification.id).where(*ours, handoff_email_may_have_gone(now)).limit(1)).first()
    if busy is not None:
        return False
    db.execute(update(Notification).where(*ours, Notification.target_type == EMAIL_PENDING,
                                          Notification.claimed_at.is_(None))
               .values(target_type=EMAIL_FAILED, next_send_at=None))
    admins = db.execute(
        select(User).where(User.org_id == org_id, User.role == "admin", User.disabled.is_(False))
        .order_by(User.email)
    ).scalars().all()
    for admin in admins:
        db.add(Notification(
            org_id=org_id, user_id=admin.id, kind=HANDOFF_REFUSED_KIND, level="warning",
            title="A sign-in with your SDK key was refused",
            body=("An old version of the desktop app, or someone with this workspace's SDK key, tried to sign "
                  f"in and was refused. {admin.email} is emailed about it, at most once a day."),
            target_type=EMAIL_PENDING, target_id=now.astimezone(timezone.utc).isoformat(), send_tries=0))
    return True


def handoff_refused_email() -> tuple[str, str]:
    """The tripwire email: the handoff's own advice to regenerate the key, given for the case it fits."""
    return et.layout(
        title="A sign-in with your SDK key was refused",
        preheader=HANDOFF_REFUSED_SUBJECT,
        blocks=[
            et.paragraph("An old version of the Foxy Audit desktop app, or someone with your workspace's SDK key, "
                         "tried to sign in to the dashboard with that key. The sign-in was refused: it needs the "
                         "latest version of the desktop app, which asks for a code we email to you."),
            et.paragraph("The dashboard shows how many tries were refused and when the last one came. We send this "
                         "email at most once a day."),
            et.callout("Does nobody in your team still run an old version of the desktop app? Then someone else has "
                       "your workspace's SDK key. Regenerate the key now: sign in to the dashboard, open Access, and "
                       "choose Regenerate API key. That revokes every key in the workspace and issues one new key in "
                       "their place.", tone="warn"),
            et.muted("If someone in your team runs an old version, ask them to update the app. The tries stop once "
                     "they do."),
        ],
        cta={"label": "Open the dashboard", "url": _dashboard_url()},
        surface="customer",
    )


def send_handoff_refused_alert(db: Session, marker: Notification) -> str:
    """Attempt one staged tripwire email. Returns the state it earned (#405's words)."""
    org = db.get(Organization, marker.org_id)
    if org is None or org.deleted_at is not None or org.suspended:
        return EMAIL_UNDELIVERABLE
    user = db.get(User, marker.user_id)
    if user is None or user.disabled or user.role != "admin":
        return EMAIL_UNDELIVERABLE
    to = user.email
    html, plain = handoff_refused_email()
    # Release the read transaction BEFORE the network send (see send_breach_alert).
    db.commit()
    return EMAIL_SENT if email_mod.send_email(
        to=to, subject=HANDOFF_REFUSED_SUBJECT, html=html, text=plain) else EMAIL_FAILED


def send_handoff_refused_alerts(db: Session, *, limit: int = 1, now: datetime | None = None) -> int:
    """The worker's sweep for the tripwire markers: claim, send, settle (see the block above). Returns emails sent.
    Sends at most `limit` a call; closes any number of stale claims, which costs no send. L55 (Amendment 3, D2) · the
    sweep itself is `sweep_staged_alerts`, shared with Live proof's alerts; this is its call for the tripwire."""
    return sweep_staged_alerts(db, kind=HANDOFF_REFUSED_KIND, send_one=send_handoff_refused_alert,
                               label="refused-sign-in", limit=limit, now=now)


def sweep_staged_alerts(db: Session, *, kind: str, send_one, label: str, limit: int = 1,
                        now: datetime | None = None, replaced=None) -> int:
    """Claim, send, settle the staged per-admin markers of one `kind` (the tripwire's, Live proof's): the block above
    the tripwire's constants says how. `send_one(db, marker)` attempts one email and returns the state it earned;
    `label` names the kind in the log. `replaced`, when given, is a condition on a marker that a newer one replaced
    (Live proof's, rework 1 R2): such a marker still pending and unclaimed is closed as `email_failed`, unsent, before
    the pick. Returns emails sent."""
    now = now or datetime.now(timezone.utc)
    if replaced is not None:
        dropped = db.execute(update(Notification).where(
            Notification.kind == kind, Notification.target_type == EMAIL_PENDING, Notification.claimed_at.is_(None),
            replaced).values(target_type=EMAIL_FAILED, next_send_at=None).execution_options(
                synchronize_session=False)).rowcount
        if dropped:
            log.info("%s alerts: %d replaced by a newer one; closed unsent", label, dropped)
    # #485 (iv) · every claim that outlived its hold, in one statement: the probe below read `limit + 20` rows, fresh
    # markers first, so stale claims past that waited for later ticks. Claimed, never settled: the send's fate is
    # unknown, so it is never sent again. SKIP LOCKED, as the probe: a marker another worker holds is its own.
    # L17 rework 1 · it keeps its claim time and its hold's end (`next_send_at`): the cap reads that pair as an email
    # that may have gone (`handoff_email_may_have_gone`), on the last try too.
    stale = select(Notification.id).where(
        Notification.kind == kind, Notification.target_type == EMAIL_PENDING,
        Notification.claimed_at.is_not(None), Notification.next_send_at <= now).with_for_update(skip_locked=True)
    closed = db.execute(update(Notification).where(Notification.id.in_(stale))
                        .values(target_type=EMAIL_FAILED)).rowcount
    if closed:
        log.warning("%s alerts: %d claim(s) never settled; closed as failed, not resent", label, closed)
    picked = db.execute(
        select(Notification).where(
            Notification.kind == kind, Notification.target_type == EMAIL_PENDING,
            Notification.user_id.is_not(None), Notification.claimed_at.is_(None),
            or_(Notification.next_send_at.is_(None), Notification.next_send_at <= now))
        .order_by(Notification.send_tries, Notification.created_at)
        .limit(limit).with_for_update(skip_locked=True)
    ).scalars().all()
    claimed = []
    for marker in picked:
        marker.send_tries = (marker.send_tries or 0) + 1
        marker.claimed_at, marker.next_send_at = now, now + HANDOFF_CLAIM_HOLD
        claimed.append(marker.id)
    db.commit()
    sent = 0
    for marker_id in claimed:
        marker = db.get(Notification, marker_id)
        try:
            state = send_one(db, marker)
        except Exception as exc:            # noqa: BLE001 (one alert must not stop the sweep)
            db.rollback()
            log.warning("%s alert %s failed: %s", label, marker_id, exc)
            state = EMAIL_FAILED
        try:
            # #605 · only the claim this sweep made: a send that outlived HANDOFF_CLAIM_HOLD may have been closed as
            # stale by another worker meanwhile, and that close (claim time and hold's end kept, so the cap counts
            # it) is left as it stands, never overwritten as sent or as a try to repeat.
            marker = db.execute(select(Notification).where(
                Notification.id == marker_id, Notification.target_type == EMAIL_PENDING,
                Notification.claimed_at == now).with_for_update()).scalar_one_or_none()
            if marker is None:
                log.warning("%s alert %s was closed as stale while it sent; left as closed", label, marker_id)
            elif state in (EMAIL_SENT, EMAIL_UNDELIVERABLE):
                marker.target_type, marker.next_send_at = state, None
            elif marker.send_tries >= HANDOFF_ALERT_TRIES:
                # #485 · its fate is known (every try failed), so it keeps no claim time: only a claim the sweep
                # closed as stale keeps one, and only that counts against the 24-hour cap as an email that may
                # have gone (`handoff_email_may_have_gone`).
                marker.target_type, marker.next_send_at, marker.claimed_at = EMAIL_FAILED, None, None
            else:
                marker.claimed_at = None
                marker.next_send_at = now + HANDOFF_ALERT_GAPS[marker.send_tries - 1]
            db.commit()
        except Exception as exc:            # noqa: BLE001 (left claimed: the next sweep closes it, never resends)
            db.rollback()
            log.warning("could not settle %s alert %s: %s", label, marker_id, exc)
        sent += state == EMAIL_SENT
    return sent


# ── L55 · Live proof's customer alerts (f5-live-proof.md, section 6.1, 3 and Amendment 3, 7 and D1) ──────────────
#
# `proof._run_one` finds the turn when it records one of the workspace's seven checks: `fail` after a `pass` (or after
# no decisive result) is red, `pass` after a `fail` is green; `not_run` and `not_configured` never move it. It stages
# here, in the result's own transaction, so a recorded turn is a staged alert and a failed stage leaves the result
# unrecorded for the next pass. No repeat while a check stays red, and no state of its own: the proof history is it.
# The platform's three checks alert staff only (D1, `proof.alert_failures`). One marker per active admin, listed in-app
# to admins (`ADMIN_ONLY_KINDS`), emailed by `sweep_staged_alerts` (claim, retry after HANDOFF_ALERT_GAPS, then
# `email_failed`, which the staff console's email-failure card counts and its resend gives one more try).
LIVE_PROOF_TURNS = ("red", "green")


def _live_proof_when(iso: str) -> str:
    """Rework 1 (R1) · the canonical time of `target_id` (`2026-11-09T05:00:00Z`) as the alert says it:
    `2026-11-09 05:00 UTC`, as the share page does."""
    return f"{iso[:10]} {iso[11:16]} UTC" if iso else "an unrecorded time"


def live_proof_replaced():
    """Rework 1 (R2) · a `live_proof` marker that a newer one replaced: the same admin has a later marker for the same
    check (`target_id` starts `<check>:`). It is never emailed: a red email sent after the green one would leave the
    customer's newest email saying failing while Proof says passing. The sweep closes it unsent, as `email_failed`
    (it did not go: no new state), and the staff resend does not re-stage it. Rework 2 (R11) · the same workspace too:
    an admin's markers are all in the admin's workspace, so nothing changes but the index (`ix_notifications_org`)."""
    newer = aliased(Notification)
    return exists().where(newer.kind == LIVE_PROOF_KIND, newer.org_id == Notification.org_id,
                          newer.user_id == Notification.user_id,
                          func.split_part(newer.target_id, ":", 1) == func.split_part(Notification.target_id, ":", 1),
                          newer.created_at > Notification.created_at)


def stage_live_proof_alerts(db: Session, *, org_id, check: str, turn: str, now: datetime) -> int:
    """Add one `email_pending` marker per active admin of the workspace to the CALLER's transaction (never committed
    here). Returns how many. Nothing with user notifications off. `target_id` is `<check>:<turn>:<UTC time>`, which the
    email reads back; the words name the check in plain words and nothing a record holds."""
    from .proof import PLAIN
    if not get_settings().user_notifications_enabled or turn not in LIVE_PROOF_TURNS:
        return 0
    plain = PLAIN[check]
    when = now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    admins = db.execute(
        select(User).where(User.org_id == org_id, User.role == "admin", User.disabled.is_(False))
        .order_by(User.email)
    ).scalars().all()
    red = turn == "red"
    for admin in admins:
        db.add(Notification(
            org_id=org_id, user_id=admin.id, kind=LIVE_PROOF_KIND, level="critical" if red else "info",
            title=f"Live proof: \u201c{plain}\u201d " + ("failed" if red else "passes again"),   # L56 R4: quoted
            body=(f"The Live proof check \u201c{plain}\u201d " + ("failed" if red else "passed again")
                  + f" at {_live_proof_when(when)}. Open Proof to see the result. {admin.email} is emailed about it"
                  + (", and again when it passes; not while it stays failed." if red else ".")),
            target_type=EMAIL_PENDING, target_id=f"{check}:{turn}:{when}", send_tries=0))
    return len(admins)


def live_proof_email(check: str, turn: str, when: str) -> tuple[str, str, str]:
    """(subject, html, text) for one Live proof alert: the check in plain words, what happened and when, and where to
    look. Content-blind: no evidence, no record, no workspace id."""
    from .proof import PLAIN
    plain = PLAIN.get(check, check)
    red = turn == "red"
    subject = f"Live proof: \u201c{plain}\u201d " + ("failed" if red else "passes again") + " \u00b7 Foxy Audit"
    blocks = [
        et.paragraph(f"Live proof checks your workspace every hour. The check \u201c{plain}\u201d "
                     + ("failed" if red else "passed again") + f" in the pass at {_live_proof_when(when)}."),
    ]
    if red:
        blocks.append(et.callout("Open Proof in your dashboard to see the result and the numbers it judged by. We "
                                 "email you again when this check passes, not while it stays failed.", tone="bad"))
    else:
        blocks.append(et.muted("Nothing more to do. Proof in your dashboard shows each check's newest result."))
    html, plain_text = et.layout(title=("A Live proof check failed" if red else "A Live proof check passes again"),
                                 preheader=subject, blocks=blocks,
                                 cta={"label": "Open the dashboard", "url": _dashboard_url()}, surface="customer")
    return subject, html, plain_text


def send_live_proof_alert(db: Session, marker: Notification) -> str:
    """Attempt one staged Live proof email. Returns the state it earned (#405's words)."""
    org = db.get(Organization, marker.org_id)
    if org is None or org.deleted_at is not None or org.suspended:
        return EMAIL_UNDELIVERABLE
    user = db.get(User, marker.user_id)
    if user is None or user.disabled or user.role != "admin":
        return EMAIL_UNDELIVERABLE
    check, turn, when = (str(marker.target_id or "").split(":", 2) + ["", "", ""])[:3]
    to = user.email
    subject, html, plain_text = live_proof_email(check, turn, when)
    db.commit()                             # release the read transaction BEFORE the network send
    return EMAIL_SENT if email_mod.send_email(to=to, subject=subject, html=html, text=plain_text) else EMAIL_FAILED


def send_live_proof_alerts(db: Session, *, limit: int = 1, now: datetime | None = None) -> int:
    """The worker's sweep for Live proof's markers (`sweep_staged_alerts`). Returns emails sent."""
    return sweep_staged_alerts(db, kind=LIVE_PROOF_KIND, send_one=send_live_proof_alert, label="live-proof",
                               limit=limit, now=now, replaced=live_proof_replaced())

# ── worker thread ───────────────────────────────────────────────────────────
def send_trial_ending_notices(db: Session, *, today: date | None = None) -> int:
    """Warn the billing contact before a trial ends (P3 §4.4).

    The owner asked for "3-4 days before anything changes". A trial expiring is
    the one dated change this product actually has, so that is what this warns
    about — settings.billing_change_notice_days ahead of the date.

    NOT gated on a notification preference: this says money is about to behave
    differently, and somebody who muted product updates has not agreed to be
    surprised by that. Deduped on the trial's own end date, so re-running the
    sweep any number of times sends one email."""
    s = get_settings()
    today = today or datetime.now(timezone.utc).date()
    target = today + timedelta(days=s.billing_change_notice_days)
    sent = 0
    for org in _live_orgs(db):
        try:
            # Normalise to UTC before taking the date. psycopg hands back
            # timestamptz in the SERVER's local zone, so a bare .date() compares a
            # local calendar day against a UTC one and fires the notice a day
            # early or late depending on the deployment's timezone and the hour.
            if org.trial_ends_at is None:
                continue
            # pre-paddle P2 · a workspace nobody let in has no trial to end. An
            # existing free one stamped before P2 is locked (`pending_lock`), and
            # "your trial ends on ..." would describe access it does not have.
            if billing_state.awaiting_approval(org):
                continue
            ends_date = org.trial_ends_at.astimezone(timezone.utc).date()
            if ends_date != target:
                continue
            ends = ends_date.isoformat()
            if _marker_exists(db, org.id, "billing_change", ends):
                continue
            recipients = sorted({u.email for u in _org_users(db, org.id) if u.role == "admin"}
                                | ({org.contact_email} if org.contact_email else set()))
            if not recipients:
                continue
            plan = org.plan_tier or "free"
            marker = Notification(
                org_id=org.id, kind="billing_change", level="info",
                title=f"Your trial ends on {ends}",
                body=("Nothing is charged automatically. Upgrade from Settings → "
                      "Billing if you want to keep the paid features."),
                target_type="billing_change", target_id=ends)
            db.add(marker)
            db.commit()
            marker_id = marker.id
            html, plain = et.layout(
                title="Your Foxy Audit trial ends soon",
                preheader=f"Your trial ends on {ends}. Nothing is charged automatically.",
                blocks=[
                    et.paragraph(f"Your Foxy Audit trial ends on {ends}, in "
                                 f"{s.billing_change_notice_days} days."),
                    et.info_rows([("Trial ends", ends), ("Current plan", plan)]),
                    et.callout("You will not be charged. Nothing happens to your card "
                               "unless you choose to upgrade. Your evidence and your "
                               "ledger stay exactly where they are.", tone="info"),
                    et.muted("This is a billing notice, not a marketing email, so it is "
                             "sent whatever your notification settings say."),
                ],
                cta={"label": "Review your plan", "url": _dashboard_url()},
                surface="customer",
            )
            delivered = sum(1 for to in recipients if email_mod.send_email(
                to=to, subject="Your Foxy Audit trial ends soon", html=html, text=plain))
            if delivered:
                sent += delivered
            else:
                _drop_marker(db, marker_id)   # nobody got it — let a later pass retry
        except Exception as exc:              # noqa: BLE001 — one org must not stop the sweep
            db.rollback()
            log.warning("trial-ending notice failed for org %s: %s", org.id, exc)
    return sent


# ── (f) "ask an admin to upgrade" — raised by a REQUEST, not by the sweep ───
#
# Every other sender here runs on the background thread and decides for itself
# that something happened. This one is raised by a person pressing a button
# (`POST /v1/billing/upgrade-request`), because buying a plan is admin-only and
# a member who wanted one had no in-product path at all (#56).
#
# It lives in this module rather than the router so the marker logic stays where
# markers live. `latest_upgrade_request` is `_marker_since` widened to hand back
# the row instead of a bool — the caller needs the timestamp to tell somebody
# *when* the admins were told — and not a fourth dedupe pattern.
#
# NO EMAIL, and that is why `_wants` is not consulted. The three preference keys
# in this module gate emails; the in-app row is written unconditionally for every
# kind (`breach` in account.py, `key_rotation` above). Emailing would need a
# fourth preference and a fourth Settings toggle to switch it off, and shipping
# an unswitchable email is the wrong half of that trade — so this sends none, and
# reaches admins the way `billing_change` already does.
UPGRADE_REQUEST_KIND = "upgrade_request"
UPGRADE_REQUEST_COOLDOWN_HOURS = 24


def latest_upgrade_request(db: Session, org_id) -> Notification | None:
    """The most recent ask still inside the cooldown, or None."""
    since = (datetime.now(timezone.utc)
             - timedelta(hours=UPGRADE_REQUEST_COOLDOWN_HOURS))
    return db.execute(
        select(Notification).where(
            Notification.org_id == org_id,
            Notification.kind == UPGRADE_REQUEST_KIND,
            Notification.created_at >= since)
        .order_by(Notification.created_at.desc()).limit(1)
    ).scalars().first()


def record_upgrade_request(db: Session, org_id, requester: User
                           ) -> tuple[Notification, bool]:
    """Tell the admins once. Returns (the notification, whether it was new).

    ONE ROW PER ORG PER COOLDOWN, per ORG rather than per member on purpose:
    three colleagues hitting the same wall on the same workspace is one fact, and
    three copies of it is what makes a notification list worth ignoring. The
    later callers are not silently dropped — they get the existing row back, so
    the page can say the admins were already told, and when.

    ONE ROW, ORG-WIDE (`user_id=None`), rather than one per admin. Every other
    customer notification kind is org-wide, so a second convention here would be
    one more thing to remember; per-admin rows would also mean one admin reading
    it leaves it unread for everyone else, so the team could not tell an ask had
    been picked up. It is also what lets the member who sent it see their own.

    The org row is locked first. Two members pressing the button in the same
    moment would otherwise both read "no marker" and both write one — the same
    read-then-write race `logs.py` takes this same lock for. It is held across
    one insert, on a route the limiter caps.
    """
    db.execute(select(Organization).where(Organization.id == org_id)
               .with_for_update()).scalar_one()
    existing = latest_upgrade_request(db, org_id)
    if existing is not None:
        db.rollback()               # release the lock; nothing was written
        return existing, False
    row = Notification(
        org_id=org_id, user_id=None, kind=UPGRADE_REQUEST_KIND, level="info",
        title="Someone on your team asked about upgrading",
        # Naming them is the point: an admin who cannot tell who asked cannot go
        # and talk to them. It is a colleague's work email, inside their own
        # workspace, put there by that colleague pressing a button that says so.
        body=(f"{requester.email} asked for this workspace's plan to be "
              f"upgraded. Buying or changing a plan is an admin-only action. "
              f"The options are on the Billing page."),
        target_type="billing", target_id=None)
    db.add(row)
    db.commit()
    db.refresh(row)
    return row, True


def run_once(db: Session, *, today: date | None = None) -> None:
    """One digest + rotation + billing-notice pass. Every job dedupes, so any call
    frequency is safe (the breach queue is drained separately, on a shorter tick)."""
    send_weekly_digests(db, today=today)
    send_key_rotation_reminders(db, today=today)
    send_trial_ending_notices(db, today=today)


def user_notifications_loop(stopping: dict, s) -> None:
    """Drain queued breach alerts and send the staged new-device alerts on a
    short tick; run the digest + rotation sweep on the long one. Own thread + session (mirrors usage.usage_loop) so a
    slow mail provider never stalls grading."""
    from .db import SessionLocal
    log.info("User notification jobs ON (sweep=%ss drain=%ss)",
             s.user_notifications_interval, s.breach_alert_drain_interval)
    last_sweep = 0.0
    while not stopping["flag"]:
        db = SessionLocal()
        try:
            drain_breach_alerts(db)
            send_new_device_alerts(db)       # #398 · from the marker rows the API wrote
            send_staff_device_alerts(db)
            send_workspace_deleted_notices(db)
            send_handoff_refused_alerts(db)  # cutover-security SR4 · the refusal's staged tripwire emails
            send_live_proof_alerts(db)       # L55 · Live proof's red and green emails
            now = time.monotonic()
            if now - last_sweep >= s.user_notifications_interval:
                last_sweep = now
                run_once(db)
        except Exception as exc:            # noqa: BLE001 — a bad pass must not kill the thread
            log.warning("user notifications loop error: %s", exc)
        finally:
            db.close()
        waited = 0.0
        while waited < s.breach_alert_drain_interval and not stopping["flag"]:
            time.sleep(min(1.0, s.breach_alert_drain_interval - waited))
            waited += 1.0
