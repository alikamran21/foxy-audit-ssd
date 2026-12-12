"""S1 (cutover-security) · an old desktop app's refused org-key sign-in keeps a tripwire.

D5 refuses the handoff of a desktop app older than 1.18.0 when the sign-in needs the emailed code: such an app cannot
take a code, so nothing is minted and it is told to update (`routers/auth_human.redeem_handoff`). Before D5 every try
that needed a code emailed the admin, and that email was the one sign that someone held the workspace's SDK key and
was trying it. The owner amended D5 on 2026-10-07: a refused try is still seen, but never one email per try.

Per workspace, in `handoff_refusals` (migration 0090):

* **one email a day.** A try that opens a new 24-hour window (`WINDOW`) stages one email for each active admin of
  the workspace in the durable notifications outbox, in the same transaction (rework 1 SR4,
  `user_notifications.stage_handoff_refused_alerts`); the worker sends them, claimed, with a capped back-off (rework
  2 SR8). The window opens only when that staging happened: not while user notifications are switched off, nor
  while an email went to the workspace in the last day or is in flight (SR8, SR10). No mail is sent from the request.
* **one sign-in history row per address a day** (rework 2 SR11). A try writes a failed row in `login_events` for the
  admin the token names, as the password path writes one, unless the workspace already has one from the same address
  (`ip_hash`) in the last 24 hours: then it adds to that row's `attempts` and moves its `last_attempt_at` (rework 1
  SR2). So a stolen key's addresses each show, with their own counts, and the customer's own office cannot absorb
  them. The rows a refusal writes are the ones with `last_attempt_at` set, from their first try.
* **the dashboard notice.** `unseen` counts the tries since an admin last dismissed the notice, and `last_at` is the
  latest one. Dismissing sets `unseen` to 0; the next try starts it again.

The rate limits sit in front of this (`auth_human.HANDOFF_REFUSED_PER_ORG` and the redeem's per-address limit), so
the counts are of the tries that reached it, and the writes here are bounded however many addresses try.

Rework 1 SR5 · every write here is scoped to the workspace first (`auth._scope_org`, as `_establish_session` does
before its insert), so the record works under a login role without BYPASSRLS: `handoff_refusals` and
`notifications` are FORCE-RLS tables.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from . import login_history, user_notifications
from .auth import _scope_org
from .models import HandoffRefusal, LoginEvent

_log = logging.getLogger("foxy.handoff_refusals")

#: One email, and one sign-in history row, per workspace per 24 hours (the owner's amendment of D5, 2026-10-07).
WINDOW = timedelta(hours=24)


def record(db, request, user, now: datetime) -> bool:
    """Count one refused try in the workspace of `user`, the admin the handoff token names. True when this try
    opened a new window, whose admin emails it staged.

    The workspace's row is locked for the count (created first if this is its first refusal), so two tries at once
    cannot both open a window, stage the emails twice or write two rows for one address. One transaction: the history
    row, the count and the staged emails land together, or none of them does. Best-effort like
    `login_history.record`: a failure is logged and rolled back, and the refusal it records still answers 401."""
    try:
        _scope_org(db, user.org_id)
        db.execute(pg_insert(HandoffRefusal).values(org_id=user.org_id)
                   .on_conflict_do_nothing(index_elements=["org_id"]))
        state = db.execute(select(HandoffRefusal).where(HandoffRefusal.org_id == user.org_id)
                           .with_for_update()).scalar_one()
        _fold_row(db, request, user, now)
        opened = False
        if state.window_started_at is None or now - state.window_started_at >= WINDOW:
            opened = user_notifications.stage_handoff_refused_alerts(db, org_id=user.org_id, now=now)
            if opened:
                state.window_started_at = now
        state.unseen = (state.unseen or 0) + 1
        state.last_at = now
        db.commit()
        return opened
    except Exception:                       # noqa: BLE001 (the refusal answers whatever happens here)
        _log.exception("could not record a refused old-app handoff; the refusal still stands")
        db.rollback()
        return False


def _fold_row(db, request, user, now: datetime) -> None:
    """The refusal's sign-in history row, one per address a day (SR11): a new failed row for the admin the token names,
    unless the workspace has one from the same address (`ip_hash`) in the last `WINDOW`, which counts it instead. Does
    not commit."""
    row = login_history.event(request, user.email, False, user)
    same_address = (LoginEvent.ip_hash == row.ip_hash) if row.ip_hash else LoginEvent.ip_hash.is_(None)
    folded = db.execute(
        select(LoginEvent).where(
            LoginEvent.org_id == user.org_id, LoginEvent.success.is_(False),
            LoginEvent.last_attempt_at.is_not(None), same_address,
            LoginEvent.created_at >= now - WINDOW)
        .order_by(LoginEvent.created_at.desc()).limit(1).with_for_update()
    ).scalar_one_or_none()
    if folded is not None:
        folded.attempts = (folded.attempts or 1) + 1
        folded.last_attempt_at = now
    else:
        row.last_attempt_at = now
        db.add(row)


def record_refused_address(db, request, user, now: datetime) -> None:
    """L27 rework 2 · a handoff the workspace's IP allow-list refused: its failed row, folded as an old app's refusal
    is (`_fold_row`: one per address a day), so retries cannot flood the history. Not the notice's count and not the
    admins' email: those say an old app tried the key. Best-effort, as `record`."""
    try:
        _scope_org(db, user.org_id)
        _fold_row(db, request, user, now)
        db.commit()
    except Exception:                       # noqa: BLE001 (the refusal answers whatever happens here)
        _log.exception("could not record a handoff refused by the IP allow-list; the refusal still stands")
        db.rollback()


def notice(db, org_id) -> dict:
    """The dashboard notice: refused tries since an admin last dismissed it, and the latest one's time."""
    row = db.get(HandoffRefusal, org_id)
    if row is None or not row.unseen:
        return {"count": 0, "last_at": None}
    return {"count": int(row.unseen), "last_at": row.last_at.isoformat() if row.last_at else None}


def dismiss(db, org_id, now: datetime) -> int:
    """Dismiss the notice: its count goes back to 0. Returns how many tries it had shown."""
    row = db.execute(select(HandoffRefusal).where(HandoffRefusal.org_id == org_id)
                     .with_for_update()).scalar_one_or_none()
    if row is None:
        return 0
    shown = int(row.unseen or 0)
    row.unseen = 0
    row.dismissed_at = now
    return shown
