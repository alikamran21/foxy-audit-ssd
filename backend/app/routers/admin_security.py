"""Security / login monitor for the ops console (P4 · §K).

Read-only over login_events (successes AND failures). Surfaces a failed-login trend,
top offenders by address — grouped by its keyed hash, shown by its /24 or /48, never the
address itself (#439) — a lockout watchlist (emails failing repeatedly in the last day),
and a recent-attempts feed showing the same class and the browser family. Viewer-gated;
cross-org.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query
from sqlalchemy import Date, case, cast, func, select
from sqlalchemy.orm import Session

from .. import login_history
from ..handoff_refusals import WINDOW as _FOLD
from ..auth import require_platform_role
from ..config import get_settings
from ..db import get_db
from ..models import LoginEvent, StaffUser

router = APIRouter()

#: Cutover-security rework 1 SR2 · a sign-in row can stand for several tries: the rows an old desktop app's refused
#: org-key sign-ins fold into, one per workspace and address a day (rework 2 SR11), carry their count in `attempts`
#: and their latest try in `last_attempt_at`. So every number here is the SUM of `attempts`, never a count of rows, and every window, "last
#: seen" and ordering reads the latest try (`login_history.latest()`): a key refused fourteen times in a day is
#: fourteen failures on the watchlist, not one. A row's tries all count in the window its latest try falls in.
_TRIES = func.sum(LoginEvent.attempts)


def _since(when) -> tuple:
    """Rework 2 SR12 · "the row's latest try is at or after `when`", with an index-friendly bound beside it. A row's
    latest try is at most one fold window (`handoff_refusals.WINDOW`) after its first, so the `created_at` bound
    excludes nothing the `coalesce` keeps, and lets the `created_at` index carry the scan instead of the whole
    table."""
    return (LoginEvent.created_at >= when - _FOLD, login_history.latest() >= when)


def _daily_series(start):
    """(day, tries, successful tries) per UTC day from `start`. SR2: tries, not rows; a folded row's tries count on
    the day it was opened. #485 4a · filtered on the column against the first day's UTC midnight, the bound the
    `created_at` index can use; the cast it filtered on before (the same rows) read `login_events` whole."""
    day = cast(func.timezone("UTC", LoginEvent.created_at), Date)
    return (select(day, _TRIES,
                   func.coalesce(func.sum(case((LoginEvent.success.is_(True), LoginEvent.attempts), else_=0)), 0))
            .where(LoginEvent.created_at >= datetime(start.year, start.month, start.day, tzinfo=timezone.utc))
            .group_by(day))


def _offenders(db: Session, since: datetime, limit: int = 10) -> list[dict]:
    """#439 · failed sign-ins since `since`, grouped by the ADDRESS — its keyed hash,
    so two addresses in one /24 are two offenders — and shown by the address's CLASS.
    Staff see a brute-force range and how often it tried; never a person's address.

    Bounded (rework 1): the database returns at most `limit` groups, ranked by (failures
    desc, last seen desc, hash asc), as it returned 10 before #439 — a campaign from many
    addresses is when this card is read. #443 · 0094 dropped the plain address the rows
    from before 0084 held, and with it the step that hashed and merged them here."""
    failed = (LoginEvent.success.is_(False), *_since(since))
    n, last_seen = _TRIES, func.max(login_history.latest())
    groups = {key: [cls, int(c), at] for key, cls, c, at in db.execute(
        select(LoginEvent.ip_hash, func.max(LoginEvent.ip_class), n, last_seen)
        .where(*failed, LoginEvent.ip_hash.isnot(None))
        .group_by(LoginEvent.ip_hash)
        .order_by(n.desc(), last_seen.desc(), LoginEvent.ip_hash.collate("C"))
        .limit(limit)).all()}
    ranked = sorted(groups.items(),
                    key=lambda kv: (-kv[1][1], -(kv[1][2].timestamp() if kv[1][2] else 0),
                                    kv[0]))[:limit]
    return [{"ip": cls, "ip_class": cls, "failed": c,
             "last_at": at.isoformat() if at else None} for _key, (cls, c, at) in ranked]


def _networks(db: Session, since: datetime, limit: int = 10) -> list[dict]:
    """#444 · failed sign-ins since `since`, grouped by NETWORK: the /24 or /48 class every row carries (#439),
    so two addresses in one /24 are one network, shown once, with how many distinct addresses in it failed.
    Addresses never leave the server: a network carries its class, its count of addresses (distinct keyed
    hashes), its failures and its last failure.

    Bounded as _offenders is: the database returns at most `limit` networks, ranked in SQL. #443 · 0094 dropped
    the plain address the rows from before 0084 held, and with it the step that classed and merged them here."""
    failed = (LoginEvent.success.is_(False), *_since(since))
    n, last_seen = _TRIES, func.max(login_history.latest())
    addresses = func.count(func.distinct(LoginEvent.ip_hash))
    nets = {cls: [int(c), int(a), at] for cls, c, a, at in db.execute(
        select(LoginEvent.ip_class, n, addresses, last_seen)
        .where(*failed, LoginEvent.ip_hash.isnot(None))
        .group_by(LoginEvent.ip_class)
        .order_by(n.desc(), last_seen.desc(), LoginEvent.ip_class.collate("C")).limit(limit)).all()}
    ranked = sorted(nets.items(),
                    key=lambda kv: (-kv[1][0], -(kv[1][2].timestamp() if kv[1][2] else 0), kv[0] or ""))[:limit]
    return [{"network": cls, "addresses": a, "failed": c, "last_at": at.isoformat() if at else None}
            for cls, (c, a, at) in ranked]


@router.get("/v1/security/logins")
def security_logins(
    staff: StaffUser = Depends(require_platform_role("viewer")),
    db: Session = Depends(get_db),
    days: int = Query(default=7, ge=1, le=90),
):
    # ⚠ EVERY WINDOW HERE IS BOUNDED BY login_events RETENTION (vault #358).
    # `login_events` is purged at `login_events_retention_days`, so a day older
    # than that holds no rows — and this endpoint used to zero-fill missing days,
    # which renders "the data was deleted" identically to "nobody signed in".
    # A monitor that cannot tell silence from expiry is worse than one that says
    # it does not know, so the requested window is CLAMPED to what can still be
    # answered and the response reports both numbers.
    retention_days = get_settings().login_events_retention_days
    days_requested = days
    days = min(days, retention_days)
    now = datetime.now(timezone.utc)
    start = (now - timedelta(days=days - 1)).date()

    rows = db.execute(_daily_series(start)).all()
    smap = {r[0]: (int(r[1]), int(r[2])) for r in rows}
    series, d = [], start
    while d <= now.date():
        total, ok = smap.get(d, (0, 0))
        series.append({"day": d.isoformat(), "failed": total - ok, "success": ok})
        d += timedelta(days=1)

    offenders_since = now - timedelta(days=retention_days)
    # ⚠ THE DATE FILTER IS DELIBERATE (see _offenders): the window is the retention
    # window, stated as `top_offenders_window_days`, not "whatever is still on disk".
    # ⚠ `top_offenders_window_days` below MAKES THE WINDOW AVAILABLE TO STATE; the
    # console's card names it, and draws `top_networks` (#444): one bar per network.
    top_offenders = _offenders(db, offenders_since)
    top_networks = _networks(db, offenders_since)

    # ⚠ Item 3: the flag below used to be `days_requested > days` under the name
    # `truncated_by_retention`, which BLAMED the purge without checking it had
    # happened. With a stalled worker and 60 days of rows still on disk, a
    # `days=90` incident-response query was cut to 30 and told the data was
    # deleted. The name now says what the comparison measures — the CONFIGURED
    # window — and `oldest_event_at` reports what is actually on disk, so a
    # responder who needs more than the cap can see that it exists.
    oldest_event_at = db.execute(select(func.min(LoginEvent.created_at))).scalar()

    since24 = now - timedelta(hours=24)
    watchlist = [
        {"email": e, "failed_24h": int(c), "last_at": m.isoformat() if m else None}
        for e, c, m in db.execute(
            select(LoginEvent.email, _TRIES, func.max(login_history.latest()))
            .where(LoginEvent.success.is_(False), *_since(since24))
            .group_by(LoginEvent.email).having(_TRIES >= 5)
            .order_by(_TRIES.desc()).limit(20)
        ).all()
    ]

    recent = []
    # SR12 · the 50 latest tries, read through the `created_at` index: the 50th newest row by `created_at` (T) has
    # its latest try at or after T, so the 50 latest tries all fall at or after T, and each of their rows began no
    # earlier than T minus one fold window.
    fiftieth = db.execute(select(LoginEvent.created_at).order_by(LoginEvent.created_at.desc())
                          .offset(49).limit(1)).scalar()
    window = [LoginEvent.created_at >= fiftieth - _FOLD] if fiftieth is not None else []
    for x in db.execute(
            select(LoginEvent).where(*window).order_by(login_history.latest().desc()).limit(50)).scalars().all():
        # #439 · `ip` and `user_agent` keep their names (the console reads them) and
        # carry the class and the family; `ip_class` / `ua_family` say so by name.
        cls, family = login_history.coarse_view(x)
        recent.append({"email": x.email, "ip": cls, "ip_class": cls, "success": x.success,
                       "org_id": str(x.org_id) if x.org_id else None,
                       "user_agent": family, "ua_family": family,
                       "at": x.created_at.isoformat() if x.created_at else None,
                       # SR2 · additive: the tries a folded row stands for, and its latest.
                       "attempts": x.attempts or 1,
                       "last_at": x.last_attempt_at.isoformat() if x.last_attempt_at else None})

    return {"days": days,
            # `days` is the EFFECTIVE window. These say so out loud, so a caller
            # that asked for 90 is not left believing it got 90.
            "days_requested": days_requested,
            "retention_days": retention_days,
            "capped_to_retention_window": days_requested > days,
            "oldest_event_at": (oldest_event_at.isoformat()
                                if oldest_event_at else None),
            # The offenders chart answers over its own window, not `days`.
            "top_offenders_window_days": retention_days,
            "series": series, "top_offenders": top_offenders, "top_networks": top_networks,
            "watchlist": watchlist, "recent": recent}
