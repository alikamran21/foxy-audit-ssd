"""Cross-org operational health for the internal admin site."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy import Date, case, cast, func, or_, select, text
from sqlalchemy.orm import Session

from .. import admin_audit
from ..anchor import anchoring_stall
from ..backup_check import backup_status
from ..admin_audit import client_ip
from ..auth import require_platform_role, require_step_up_dep
from ..config import Settings, get_settings
from ..db import get_db
from ..platform_config import get_int
from ..rls import cross_org_visibility
from ..paused_reasons import PAUSED_REASON_PREFIXES, paused_kind
from .health import worker_stale_after
from ..models import (
    AdminAction, AuditLog, ChainAnchor, Notification, Organization, PlatformProofCheck, ProofCheck,
    StaffNotification, StaffUser, UsageDaily, WorkerHeartbeat,
)
from ..user_notifications import (
    EMAIL_FAILED, EMAIL_PENDING, EMAIL_UNDELIVERABLE, FORCE_SEND_LIMIT, HANDOFF_ALERT_TRIES,
    HANDOFF_REFUSED_KIND, LIVE_PROOF_KIND, NEW_DEVICE_KIND, STAFF_NEW_DEVICE_KIND, force_send_device_alerts,
    forceable_customer_alerts, forceable_staff_alerts, handoff_email_may_have_gone, live_proof_replaced,
)

router = APIRouter()


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value


def _iso(value: datetime | None) -> str | None:
    value = _utc(value)
    return value.isoformat() if value else None


def _age_seconds(value: datetime | None, now: datetime) -> float | None:
    value = _utc(value)
    return round(max(0.0, (now - value).total_seconds()), 3) if value else None


def _empty_health(now: datetime, db_status: str = "unavailable") -> dict:
    return {
        "status": "unavailable" if db_status != "ok" else "degraded",
        "generated_at": now.isoformat(),
        "database": {"status": db_status},
        "worker": {"status": "unavailable", "beat_at": None,
                    "age_seconds": None, "stale_after_seconds": None, "paused_reason": None,
                    "paused_kind": None},
        "grading": {"status": "unavailable", "counts": {}},
        "anchors": {"status": "unavailable", "latest_confirmed_at": None,
                     "latest_confirmed_age_seconds": None, "failed_latest": 0,
                     "stale_latest": 0, "stale_after_seconds": 0,
                     # #397 · None = not measured, never a reassuring False
                     "stalled": None},
        "circuit_breaker": {
            "state": "unavailable",
            # #483 · the breaker is read from the worker's last beat (A4-R6), so what leaves it unknown is a beat that
            # is stale, missing or could not be read, not that nothing records it.
            "detail": "not known: the breaker is read from the worker's heartbeat, and no fresh heartbeat was read",
        },
        # #309 · filesystem, not database: filled in below whether or not the
        # database answered, because a missed backup is worst exactly then.
        "backup": {"status": "unknown"},
        # #122 · present in the empty payload too. A key that only appears on the
        # happy path cannot be read as "this was checked and was fine".
        "rls": {"status": "unknown", "role": None, "blinded_tables": [],
                "detail": "the database was not reachable"},
    }


def _breaker_from_beat(reason: str | None) -> dict:
    """Rework 4 A4-R6 · the circuit breaker as the worker's last (fresh) beat states it: open while the worker waits
    out the cooldown ("waiting"), closed while it backs off ("slowed"), grades, or is paused for another reason."""
    kind = paused_kind(reason)
    if kind == "waiting":          # a waiting or slowed reason starts with its prefix, by `paused_kind`
        return {"state": "open",
                "detail": "from the worker's last beat: " + reason[len(PAUSED_REASON_PREFIXES["waiting"]):]}
    if kind == "slowed":
        return {"state": "closed",
                "detail": "from the worker's last beat: backing off: " + reason[len(PAUSED_REASON_PREFIXES["slowed"]):]}
    if kind == "paused":
        return {"state": "closed",
                "detail": "from the worker's last beat: grading is paused for another reason (the worker check says why)"}
    return {"state": "closed", "detail": "from the worker's last beat: grading"}


def build_health(db: Session, settings: Settings | None = None) -> dict:
    """Build the admin health payload from durable state only."""
    settings = settings or get_settings()
    now = datetime.now(timezone.utc)
    result = _empty_health(now)

    # #309 · the newest backup.sh dump's mtime and the host's snapshot marker,
    # through the read-only mount. Read before the database probe so the page
    # still says "backup: stale" on the day the database is the thing that died.
    result["backup"] = backup_status(settings, now=now)

    try:
        db.execute(text("SELECT 1"))
    except Exception:  # noqa: BLE001 - health must report the failed dependency
        db.rollback()
        return result

    result["database"] = {"status": "ok"}

    # #122 · ASKED BEFORE EVERYTHING IT WOULD EXPLAIN. Every figure below is an
    # unscoped read over a FORCE-RLS table, so under a role that cannot see
    # across orgs they are all zero — and zero failed, zero stale, zero
    # unanchored is exactly the shape of a healthy platform. They are not
    # published at all in that case: a confident wrong answer ranks below a
    # visible failure here, and on a recycled pooled connection they would not
    # even compute (a transaction-local set_config leaves the GUC at '' rather
    # than unset, and ''::uuid raises). worker/grading/anchors keep their
    # "unavailable" from _empty_health, which is the honest word for not-measured.
    result["rls"] = cross_org_visibility(db)
    if result["rls"]["status"] != "ok":
        result["status"] = "degraded"
        return result

    stale_after = worker_stale_after(settings)   # #480 · the readiness probe's own budget
    beat_row = db.execute(
        select(WorkerHeartbeat.beat_at, WorkerHeartbeat.paused_reason).where(WorkerHeartbeat.id == 1)
    ).one_or_none()
    # #472 item 3 · the reason the worker gave for pausing grading, or None while it grades.
    heartbeat, paused_reason = (beat_row.beat_at, beat_row.paused_reason) if beat_row else (None, None)
    worker_age = _age_seconds(heartbeat, now)
    worker_status = (
        "missing" if heartbeat is None else
        "stale" if worker_age is not None and worker_age > stale_after else "ok"
    )
    result["worker"] = {
        "status": worker_status,
        "beat_at": _iso(heartbeat),
        "age_seconds": worker_age,
        "stale_after_seconds": round(stale_after, 3),
        "paused_reason": paused_reason,
        # Rework 3 A3-R2 · the kind of pause, from the prefix the worker writes: the page keys on this, not the text.
        # Rework 4 A4-R4 · only while the heartbeat is fresh. Stale or missing, nothing is known about the worker now,
        # and a reason a dead worker left behind would read as a wait that resumes by itself.
        "paused_kind": paused_kind(paused_reason) if worker_status == "ok" else None,
    }
    # Rework 4 A4-R6 · the breaker lives in the worker's process; while its heartbeat is fresh, its last beat says
    # what the breaker was doing. Stale or missing, the empty payload's "unavailable" stands.
    if worker_status == "ok":
        result["circuit_breaker"] = _breaker_from_beat(paused_reason)

    grading_counts = {
        str(status): int(count)
        for status, count in db.execute(
            select(AuditLog.grading_status, func.count())
            .group_by(AuditLog.grading_status)
        ).all()
    }
    result["grading"] = {
        "status": "ok",
        "counts": grading_counts,
        "failed": grading_counts.get("failed", 0),
        "pending": grading_counts.get("pending", 0),
        "in_progress": grading_counts.get("in_progress", 0),
    }

    # One newest receipt per organization is enough to detect operator conditions.
    latest_by_org = {}
    for row in db.execute(
        select(ChainAnchor.org_id, ChainAnchor.status,
               ChainAnchor.confirmed_at, ChainAnchor.anchored_at)
        .order_by(ChainAnchor.org_id, ChainAnchor.anchored_at.desc(),
                  ChainAnchor.id.desc())
    ).all():
        latest_by_org.setdefault(row.org_id, row)

    confirmed = [
        _utc(row.confirmed_at) for row in latest_by_org.values()
        if row.status == "confirmed" and row.confirmed_at is not None
    ]
    newest_confirmed = max(confirmed) if confirmed else None
    stale_after_anchor = get_int(db, "anchor_stale_alert_seconds", settings.anchor_stale_alert_seconds)
    stale_latest = sum(
        1 for value in confirmed
        if stale_after_anchor > 0
        and (now - value).total_seconds() > stale_after_anchor
    )
    failed_latest = sum(1 for row in latest_by_org.values() if row.status == "failed")

    # C5 · THE DENOMINATOR. Everything above counts organisations that have
    # anchored at least once, so an org that has NEVER anchored is invisible on
    # this page — which is the one an operator most needs to see. Anchoring is
    # not opt-in per org: anchor_all_due sweeps `select(Organization.id)` and
    # there is no per-org flag anywhere (OrgPolicy has none); the per-plan
    # `anchor_cadence_*` settings change the INTERVAL, never whether. So with
    # anchoring enabled, every org whose chain has advanced should have one.
    #
    # "Orgs whose chain has advanced" is the honest denominator, not "all orgs":
    # a workspace that has never recorded an event has nothing to anchor, and
    # counting it as a gap would make the number permanently wrong on any
    # deployment with signups.
    #
    # ⚠ SHAPE MEASURED, NOT ASSUMED. `SELECT DISTINCT org_id FROM audit_logs`
    # scans the whole index — 112ms over 1.5M events. Driving from
    # `organizations` and probing per org stops at the first matching row:
    # 1.46ms for the same answer, and it scales with the ORG count rather than
    # the event count, which is the right shape for a metric on a polled page.
    live_event_orgs = set(db.execute(
        select(Organization.id).where(
            Organization.deleted_at.is_(None),
            select(AuditLog.org_id).where(AuditLog.org_id == Organization.id)
            .exists(),
        )
    ).scalars().all())
    anchored_orgs = len(live_event_orgs & set(latest_by_org))

    # #397 · THE STALL. Everything above reads RECEIPTS, and a sweep that never
    # reaches the provider writes none — production anchored nothing for a month
    # with failed_latest = 0 and stale_latest = 0 (the stale threshold is 0 =
    # off by default). This reads the LEDGER: events that arrived and are not
    # covered by any confirmed anchor, older than the worker's grace. Same
    # function the worker pages from, so the page and the pager agree.
    stall = anchoring_stall(db, settings, now=now)

    result["anchors"] = {
        "status": ("stalled" if stall["stalled"]
                   else "ok" if failed_latest == 0 and stale_latest == 0 else "degraded"),
        "provider": settings.anchor_provider,
        "enabled": bool(settings.anchor_enabled),
        "latest_confirmed_at": _iso(newest_confirmed),
        "latest_confirmed_age_seconds": _age_seconds(newest_confirmed, now),
        "failed_latest": failed_latest,
        "stale_latest": stale_latest,
        "stale_after_seconds": stale_after_anchor,
        # C5 · coverage. `expected` is 0 on a deployment where nothing has been
        # captured yet — that is an absence, not 0%, and the console renders the
        # two differently.
        "expected_orgs": len(live_event_orgs),
        "anchored_orgs": anchored_orgs,
        "stalled": stall["stalled"],
        "stalled_orgs": stall["stalled_orgs"],
        "staff_chain_stalled": stall["staff_chain_stalled"],
        "stall_grace_seconds": stall["stall_grace_seconds"],
        "oldest_unanchored_event_at": stall["oldest_unanchored_event_at"],
    }

    degraded = (
        worker_status != "ok"
        # #483 · an open breaker grades nothing until its trial, so the platform is degraded while it waits.
        or result["circuit_breaker"]["state"] == "open"
        or grading_counts.get("failed", 0) > 0
        or failed_latest > 0
        or stale_latest > 0
        or stall["stalled"]
        or result["backup"]["status"] == "stale"
    )
    result["status"] = "degraded" if degraded else "ok"
    return result


@router.get("/v1/health")
def system_health(
    staff: StaffUser = Depends(require_platform_role("viewer")),
    db: Session = Depends(get_db),
):
    return build_health(db)


# ============================ Ops trends (Phase 1) ============================
# HONEST subset only: worker_heartbeat is a single current-value row and wallet
# balance is a live RPC (neither has stored history), so those are NOT charted.
# Real, durable series: grading throughput (usage_daily) + anchor activity
# (chain_anchors timestamps) + persisted alert-ack history (admin_actions).


@router.get("/v1/health/trends")
def health_trends(
    days: int = Query(default=14, ge=1, le=90),
    staff: StaffUser = Depends(require_platform_role("viewer")),
    db: Session = Depends(get_db),
):
    """Grading throughput + anchor activity per day, cross-org, zero-filled."""
    today = datetime.now(timezone.utc).date()
    start = today - timedelta(days=days - 1)

    gmap = {
        r[0]: (int(r[1]), int(r[2]), int(r[3]))
        for r in db.execute(
            select(UsageDaily.day,
                   func.coalesce(func.sum(UsageDaily.graded_count), 0),
                   func.coalesce(func.sum(UsageDaily.failed_count), 0),
                   func.coalesce(func.sum(UsageDaily.pending_count), 0))
            .where(UsageDaily.day >= start)
            .group_by(UsageDaily.day)
        ).all()
    }
    dexpr = cast(func.timezone("UTC", ChainAnchor.anchored_at), Date)
    amap = {
        r[0]: (int(r[1]), int(r[2]))
        for r in db.execute(
            select(dexpr, func.count(),
                   func.coalesce(func.sum(case((ChainAnchor.status == "confirmed", 1),
                                               else_=0)), 0))
            .where(dexpr >= start)
            .group_by(dexpr)
        ).all()
    }
    grading, anchors, d = [], [], start
    while d <= today:
        g = gmap.get(d, (0, 0, 0))
        a = amap.get(d, (0, 0))
        grading.append({"day": d.isoformat(), "graded": g[0], "failed": g[1], "pending": g[2]})
        anchors.append({"day": d.isoformat(), "anchored": a[0], "confirmed": a[1]})
        d += timedelta(days=1)
    return {"days": days, "grading": grading, "anchors": anchors}


@router.get("/v1/health/alert-history")
def alert_history(
    limit: int = Query(default=50, ge=1, le=200),
    staff: StaffUser = Depends(require_platform_role("viewer")),
    db: Session = Depends(get_db),
):
    """Persisted alert acknowledgements (admin_actions where action='alert.ack')."""
    from ..models import StaffUser as _Staff
    rows = db.execute(
        select(AdminAction, _Staff.email)
        .join(_Staff, _Staff.id == AdminAction.staff_user_id, isouter=True)
        .where(AdminAction.action == "alert.ack")
        .order_by(AdminAction.created_at.desc())
        .limit(limit)
    ).all()
    return {"items": [
        {"id": str(a.id), "actor": email, "target_id": a.target_id,
         "target_type": a.target_type, "detail": a.detail,
         "at": a.created_at.isoformat() if a.created_at else None}
        for a, email in rows
    ]}


# ── the security e-mails that did not go (#402) ─────────────────────────────
#
# A new-device marker walks email_pending → email_sent, or → email_failed after
# ONE attempt. That single attempt is deliberate — it is parity with the
# in-process queue #398 replaced, which consumed a failed item too — but until
# now NOTHING read email_failed back. A sixty-second mail outage silently threw
# away the alert #361 spent a migration protecting, and no surface said so.
#
# Both tables, because both stage one: customers in `notifications` and staff in
# `staff_notifications`, which are different tables with different owners and
# the same failure.
# ⚠ #405 · TWO WORDS, NOT ONE. `email_failed` is RETRYABLE — the mailer did not
# take it this time — and a resend is the right answer. `email_undeliverable` is
# TERMINAL: there is no mailbox, because the org is gone, suspended or
# soft-deleted, or the user is gone or disabled. Both "did not go", so both
# belong on this card; but the old count read only `email_failed`, and the sweep
# wrote `email_failed` for the terminal case too, so an operator pressed resend
# on a day that re-failed instantly and could never clear. The two are counted
# apart here and said apart in the console.
#
# The alert itself is NOT lost in either case — the in-app `notifications` row
# stands. It is the e-mail that did not go.
_COUNTED = (EMAIL_FAILED, EMAIL_UNDELIVERABLE)

# The GROUPING expression, and only that. It must not be used to FILTER: an
# expression over the column is not sargable, so the day could only ever be a
# recheck Filter on top of whatever index was chosen, never an Index Cond
# (#406 — measured at 135 buffers against 6). `_utc_midnight` below is what the
# WHERE clauses use instead, and the two are exactly equivalent because
# `created_at` is `timestamptz` and this expression is UTC-based.
_CUSTOMER_DAY = cast(func.timezone("UTC", Notification.created_at), Date)
_STAFF_DAY = cast(func.timezone("UTC", StaffNotification.created_at), Date)


def _utc_midnight(day) -> datetime:
    """The instant a UTC day begins — the sargable form of `utc_day(x) = day`."""
    return datetime(day.year, day.month, day.day, tzinfo=timezone.utc)


def _tally(column, state):
    """count(*) of one state inside a grouped row — one scan per table, not one
    per word."""
    return func.sum(case((column == state, 1), else_=0))


#: (model, its new-device kind, its day expression) for the two tables that
#: stage a marker. Customers in `notifications`, staff in `staff_notifications`
#: — different tables, different owners, the same failure, and a count that
#: reads one of them is a count that misses half the outage.
#: Cutover-security rework 2 SR10 · the customer side counts the refused-sign-in tripwire too
#: (`HANDOFF_REFUSED_KIND`): a tripwire that ends `email_failed`, its retries spent, is a security e-mail that did
#: not go, and the resend below re-stages it. "Send anyway" (#408) stays the new-device alert's.
#: L55 · Live proof's red and green emails too (`LIVE_PROOF_KIND`): the same retries, the same card, the same resend.
CUSTOMER_ALERT_KINDS = (NEW_DEVICE_KIND, HANDOFF_REFUSED_KIND, LIVE_PROOF_KIND)
_SIDES = ((Notification, CUSTOMER_ALERT_KINDS, _CUSTOMER_DAY),
          (StaffNotification, (STAFF_NEW_DEVICE_KIND,), _STAFF_DAY))


def _count_query(model, kinds, day_expr, since):
    """One grouped scan of one table: the two states that did not go, per UTC
    day, from `since` on.

    #406 · the day is filtered as a RANGE on `created_at` so 0081's partial
    index can carry it in the Index Cond; the cast is only the GROUP BY.
    Grouping an indexed range is cheap — filtering on an expression is what
    could not be. Factored out, like `_pending_new_device_query` is for 0080,
    so the guard EXPLAINs the query the route runs rather than a copy of it."""
    return (select(day_expr,
                   _tally(model.target_type, EMAIL_FAILED),
                   _tally(model.target_type, EMAIL_UNDELIVERABLE))
            .where(model.kind.in_((kinds,) if isinstance(kinds, str) else tuple(kinds)),
                   model.target_type.in_(_COUNTED),
                   model.created_at >= since)
            .group_by(day_expr))


def _in_utc_day(model, target):
    """The half-open range that IS `utc_day(created_at) = target`, as criteria
    0081 can serve. The same shape as `_count_query`'s lower bound, and for the
    same reason."""
    return (model.created_at >= _utc_midnight(target),
            model.created_at < _utc_midnight(target + timedelta(days=1)))


def _failed_by_day(db: Session, start):
    """``{date: [customer, staff, customer_undeliverable, staff_undeliverable]}``
    for markers that did not go on or after `start`."""
    since = _utc_midnight(start)
    out: dict = {}
    for slot, (model, kinds, day_expr) in enumerate(_SIDES):
        for day, failed, undeliverable in db.execute(
                _count_query(model, kinds, day_expr, since)).all():
            row = out.setdefault(day, [0, 0, 0, 0])
            row[slot] = int(failed or 0)
            row[slot + 2] = int(undeliverable or 0)
    return out


def _forceable_by_day(db: Session, start):
    """``{date: [customer, staff]}`` — of the terminal markers on each day,
    how many an operator can still send (#408).

    Terminal is not final. Five causes write `email_undeliverable`; three are
    beyond anyone's reach (the org row is gone, the org is soft-deleted, the
    user row is gone) and two are a switch somebody can throw (the org is
    suspended for billing, the user is disabled). The console has to say which
    of those an operator is looking at, and only offer a button for the second.

    ⚠ ASKED ONLY WHEN THERE IS SOMETHING TO ASK ABOUT. This page is POLLED, and
    #406 exists because a polled cost repeats for as long as anyone has the tab
    open. The caller skips this entirely when the window holds no terminal
    marker at all, which is the ordinary case — so the ordinary poll pays
    nothing for it. When it does run, `target_type = 'email_undeliverable'`
    implies 0081's partial predicate, so the index carries the scan and each
    surviving marker costs a primary-key lookup.

    The predicate itself lives in `user_notifications` and is SHARED with the
    override, so the button this count offers and the rows that override acts
    on cannot drift apart.
    """
    since = _utc_midnight(start)
    out: dict = {}
    customer = forceable_customer_alerts(
        select(_CUSTOMER_DAY, func.count())
    ).where(Notification.created_at >= since).group_by(_CUSTOMER_DAY)
    for day, n in db.execute(customer).all():
        out.setdefault(day, [0, 0])[0] = int(n or 0)
    staff = forceable_staff_alerts(
        select(_STAFF_DAY, func.count())
    ).where(StaffNotification.created_at >= since).group_by(_STAFF_DAY)
    for day, n in db.execute(staff).all():
        out.setdefault(day, [0, 0])[1] = int(n or 0)
    return out


#: How far back either side of this pair will look. ONE constant, because the
#: resend used to accept any date at all while the count stopped at 90 days —
#: and the resend's own docstring gave "we do not mail a year-old alert" as the
#: reason it is per-day. A rationale the code does not keep is worse than none.
_FAILURE_WINDOW_DAYS = 90


@router.get("/v1/health/email-failures")
def email_failures(
    days: int = Query(default=14, ge=1, le=_FAILURE_WINDOW_DAYS),
    staff: StaffUser = Depends(require_platform_role("viewer")),
    db: Session = Depends(get_db),
):
    """Security e-mails that did not send (the new-device alerts, and since cutover-security rework 2 SR10 the
    refused-sign-in tripwire once its retries are spent), per UTC day, cross-org.

    Zero-filled like `/health/trends`, so a quiet fortnight reads as fourteen
    zeroes rather than as an empty list that could equally mean "the query
    returned nothing" — and `total` is the window's sum, which is the number the
    page decides whether to raise anything about.

    ⚠ #405 · `customer`/`staff`/`total` count the RETRYABLE failures and nothing
    else, so `total` keeps meaning exactly what it meant and what the resend
    acts on. The terminal ones are beside them in
    `customer_undeliverable`/`staff_undeliverable`/`undeliverable`, summed into
    `undeliverable_total`: markers with no mailbox to reach, which a resend
    cannot help and does not touch. The in-app alert row stands in both cases.

    ⚠ #408 · AND THE TERMINAL ONES ARE TWO DIFFERENT FACTS.
    `customer_forceable`/`staff_forceable`/`forceable` are the SUBSET of the
    undeliverable count that a human can still send: the workspace is suspended
    or the account is disabled, so the mailbox exists and a switch can be
    thrown. The rest — `undeliverable` minus `forceable` — is final: there is no
    address left to type. The console words the two apart and offers "send
    anyway" for the first only. Derived at read time, not stored, so a
    workspace un-suspended an hour ago reads as sendable now.

    Staff reads are unscoped (`require_staff` never sets `app.current_org`), so
    this counts every tenant. The health page already reports whether that is
    honest for this role, through `cross_org_visibility` — if RLS ever applied
    here, every figure below would be zero and that check is what says so.
    """
    today = datetime.now(timezone.utc).date()
    start = today - timedelta(days=days - 1)
    found = _failed_by_day(db, start)
    # The second query is skipped outright on a window with no terminal marker
    # — the ordinary case on a polled page (#406's lesson, applied forward).
    forceable = (_forceable_by_day(db, start)
                 if any(row[2] or row[3] for row in found.values()) else {})
    items, day = [], start
    while day <= today:
        customer, staff_count, cust_dead, staff_dead = found.get(day, (0, 0, 0, 0))
        cust_live, staff_live = forceable.get(day, (0, 0))
        items.append({"day": day.isoformat(), "customer": customer,
                      "staff": staff_count, "total": customer + staff_count,
                      "customer_undeliverable": cust_dead,
                      "staff_undeliverable": staff_dead,
                      "undeliverable": cust_dead + staff_dead,
                      "customer_forceable": cust_live,
                      "staff_forceable": staff_live,
                      "forceable": cust_live + staff_live})
        day += timedelta(days=1)
    return {"days": days, "items": items,
            "total": sum(i["total"] for i in items),
            "undeliverable_total": sum(i["undeliverable"] for i in items),
            "forceable_total": sum(i["forceable"] for i in items)}


def _resend_day(day: str):
    """The one date rule both buttons obey.

    #405 wrote it for the resend: you cannot act on a day the count cannot show
    you, and nothing has failed tomorrow. #408's override is the same act with a
    different filter, so it gets the same rule from the same place rather than a
    second copy that can drift out of step with `_FAILURE_WINDOW_DAYS`.
    """
    try:
        target = datetime.strptime(day, "%Y-%m-%d").date()
    except ValueError:
        raise HTTPException(status_code=422, detail="day must be YYYY-MM-DD")
    today = datetime.now(timezone.utc).date()
    if target > today:
        raise HTTPException(status_code=422, detail="day is in the future")
    if (today - target).days >= _FAILURE_WINDOW_DAYS:
        raise HTTPException(
            status_code=422,
            detail=f"day is more than {_FAILURE_WINDOW_DAYS} days old")
    return target


@router.post("/v1/health/email-failures/resend",
             dependencies=[Depends(require_step_up_dep)])
def resend_email_failures(
    request: Request,
    day: str = Query(..., description="UTC date, YYYY-MM-DD"),
    staff: StaffUser = Depends(require_platform_role("operator")),
    db: Session = Depends(get_db),
):
    """Re-stage one day's failed markers so the worker's sweep sends them again.

    The re-stage IS the flip back to email_pending: the sweep's probe is
    `target_type = email_pending`, so a flipped row is picked up within five
    seconds and gets exactly ONE more attempt, then lands on email_sent or back
    on email_failed. No retry loop is introduced and none is implied — pressing
    the button again is the retry, and it is a person's decision.

    ONE DAY AT A TIME, on purpose. "Resend everything that ever failed" would
    mail a year-old sign-in alert to someone who has forgotten the laptop it
    names. The e-mail itself stays truthful either way — it is built from the
    marker's own `created_at` and the session row, not from "now" — but an
    alert nobody can act on is noise, and noise is how a security channel stops
    being read.

    A marker whose session has since been purged still sends: the sign-in it
    reports happened, and the sweep already says "not recorded" for the IP and
    browser it can no longer read.

    ⚠ #405 · AN UNDELIVERABLE MARKER IS NEVER RE-STAGED. `email_undeliverable`
    means the sweep found no mailbox — the org is gone, suspended or
    soft-deleted, or the user is gone or disabled — so flipping it back to
    pending only re-fails it, which is the loop this route used to create: the
    day never cleared and the operator pressed again forever. The filter below
    is `email_failed` and only that. It is not silence either: the count of
    skipped terminal markers comes back as `undeliverable`, so pressing the
    button on a day that has nothing retryable left says what it found rather
    than reporting a cheerful zero.

    ⚠ STEP-UP. This is the first mutating route on this router, and the only one
    anywhere that makes the platform MAIL END USERS ACROSS EVERY TENANT. The
    operator role alone is what acknowledging an alert needs; sending mail on a
    customer's behalf is at least that dangerous, so it carries the same grant
    an alert ack does. The console needs no change: its `api()` catches 403
    `step_up_required`, prompts, and retries once inside the grant window.

    ⚠ THE WINDOW IS ENFORCED, not just described. `day` used to accept any date,
    so the paragraph above about not mailing a year-old alert was a sentence and
    not a rule. It is now the same `_FAILURE_WINDOW_DAYS` the count uses — you
    cannot re-stage a day the count cannot show you — and a future date is
    refused, because nothing has failed tomorrow.
    """
    target = _resend_day(day)

    # #406 · the same half-open range as the count, for the same reason: a day
    # is `[midnight, next midnight)` on the column itself, so 0081's index
    # carries both bounds instead of rechecking a cast on every row.
    in_day, in_day_staff = _in_utc_day(Notification, target), _in_utc_day(StaffNotification, target)

    undeliverable = int(db.execute(
        select(func.count()).select_from(Notification)
        .where(Notification.kind.in_(CUSTOMER_ALERT_KINDS),
               Notification.target_type == EMAIL_UNDELIVERABLE,
               *in_day)).scalar_one()) + int(db.execute(
        select(func.count()).select_from(StaffNotification)
        .where(StaffNotification.kind == STAFF_NEW_DEVICE_KIND,
               StaffNotification.target_type == EMAIL_UNDELIVERABLE,
               *in_day_staff)).scalar_one())

    customer = db.query(Notification).filter(
        Notification.kind == NEW_DEVICE_KIND,
        Notification.target_type == EMAIL_FAILED,
        *in_day,
    ).update({Notification.target_type: EMAIL_PENDING}, synchronize_session=False)
    # SR10 · a tripwire marker re-staged gets exactly ONE more try, as this button promises: its tries are set one
    # short of the cap, its claim and its wait cleared, so the sweep sends it on its next tick and settles it there.
    # #485 (v) · only a marker that was tried and failed (every try, or a claim the sweep closed as stale), never one
    # the next window superseded (closed unclaimed, before its tries ran out: that window's own email replaced it),
    # and only for an admin the 24-hour cap leaves open, with the stage's reading of an email
    # (`handoff_email_may_have_gone`) applied to that admin: none to them went in the last day, none is going now, and
    # none may have gone (a stale claim of the last day, this marker's own included). L17 rework 1 · by the marker's
    # own admin, where the stage reads the workspace: one admin's email that went held every other admin's failed
    # marker back. Nor while that admin has a marker pending: it goes on its own.
    emailed = select(Notification.user_id).where(      # never a NULL: NOT IN over one matches nothing
        Notification.kind == HANDOFF_REFUSED_KIND, Notification.user_id.is_not(None),
        or_(handoff_email_may_have_gone(datetime.now(timezone.utc)), Notification.target_type == EMAIL_PENDING))
    customer += db.query(Notification).filter(
        Notification.kind == HANDOFF_REFUSED_KIND,
        Notification.target_type == EMAIL_FAILED,
        or_(Notification.claimed_at.is_not(None), Notification.send_tries >= HANDOFF_ALERT_TRIES),
        Notification.user_id.notin_(emailed),
        *in_day,
    ).update({Notification.target_type: EMAIL_PENDING, Notification.send_tries: HANDOFF_ALERT_TRIES - 1,
              Notification.next_send_at: None, Notification.claimed_at: None}, synchronize_session=False)
    # L55 · a Live proof marker re-staged gets one more try the same way; it has no 24-hour cap (it is staged only
    # when a check turns), so every one that was tried and failed is re-staged, except one a newer marker for the same
    # admin and check replaced (rework 1, R2): sent after the newer one, it would be the customer's newest email.
    customer += db.query(Notification).filter(
        Notification.kind == LIVE_PROOF_KIND,
        Notification.target_type == EMAIL_FAILED,
        or_(Notification.claimed_at.is_not(None), Notification.send_tries >= HANDOFF_ALERT_TRIES),
        ~live_proof_replaced(),
        *in_day,
    ).update({Notification.target_type: EMAIL_PENDING, Notification.send_tries: HANDOFF_ALERT_TRIES - 1,
              Notification.next_send_at: None, Notification.claimed_at: None}, synchronize_session=False)
    staff_rows = db.query(StaffNotification).filter(
        StaffNotification.kind == STAFF_NEW_DEVICE_KIND,
        StaffNotification.target_type == EMAIL_FAILED,
        *in_day_staff,
    ).update({StaffNotification.target_type: EMAIL_PENDING},
             synchronize_session=False)

    total = int(customer) + int(staff_rows)
    # ⚠ WITH THE CLIENT IP, like 41 of the other 43 call sites. For the one route
    # that mails end users, "who did this" without "from where" is half a record.
    admin_audit.record_admin_action(
        db, staff, "notifications.email_resend",
        target_type="email_failed", target_id=target.isoformat(),
        detail={"customer": int(customer), "staff": int(staff_rows),
                "restaged": total, "undeliverable": undeliverable},
        ip=client_ip(request))
    db.commit()
    return {"day": target.isoformat(), "customer": int(customer),
            "staff": int(staff_rows), "restaged": total,
            "undeliverable": undeliverable}

@router.post("/v1/health/email-failures/force-send",
             dependencies=[Depends(require_step_up_dep)])
def force_send_email_failures(
    request: Request,
    day: str = Query(..., description="UTC date, YYYY-MM-DD"),
    staff: StaffUser = Depends(require_platform_role("operator")),
    db: Session = Depends(get_db),
):
    """#408 · "send anyway": one day's terminal markers that a human CAN reach.

    The resend above moves `email_failed` and refuses to touch a terminal marker,
    which is right — re-staging one hands it to a sweep that re-derives the same
    refusal five seconds later, the forever-loop #405 closed. But `terminal` is
    not `final`. Two of its five causes are a switch somebody can throw: the
    workspace is suspended for billing, or the account is disabled. The mailbox
    exists; nothing was ever going to send to it again; and until now no human
    could decide otherwise.

    THE DEFAULT DOES NOT CHANGE and should not. A new-device alert e-mailed five
    days late, after a suspension ends, has lost most of its value, and the
    in-app row is already waiting in the workspace when the user signs in — so
    nothing is auto-sent on un-suspend. This is the override for an operator who
    has the facts and judges the alert still worth sending.

    ⚠ IT NEVER OFFERS THE FINAL CASES. A hard-deleted org, a soft-deleted org, a
    hard-deleted user: there is no address to type, so `forceable_*_alerts` does
    not return those rows and this route cannot reach them however it is called.
    The console hides the button for them; this is why hiding it is enough.

    ⚠ SAME GRANT AS THE RESEND. Step-up plus `operator`, and the client IP on
    the chain — this mails end users across every tenant, and it does so past a
    refusal the platform itself wrote down. `admin_actions` records that it was a
    FORCED send and how many markers the automatic path had skipped, so the
    override reads on the chain as an override and not as an ordinary resend.

    ⚠ TWO ROWS, AND THE FIRST ONE GOES BEFORE ANY MAIL. THIS ROUTE IS NOT
    ATOMIC AND CANNOT BE.

    `_flip` commits per marker, on purpose: an e-mail cannot be rolled back, so
    a crash mid-run must leave every marker it already sent flipped and every
    marker it has not reached untouched — neither lost nor duplicated. One
    transaction around the whole route would trade that away for an atomicity
    that the mail server never had.

    But `record_admin_action`'s contract is that nothing commits before it runs:
    its chain-lock timeout answers "Nothing was changed; try again", and that
    sentence is a lie the moment a marker is already flipped. The first draft of
    this route recorded AFTER the sends and broke exactly that
    (`test_nothing_commits_before_it_records`) — the sibling resend above keeps
    the contract because it has one commit and stages the row before it.

    So: record the INTENT and commit it, then send, then record the OUTCOME.
    The audit row is durable before the first e-mail leaves, and the commit that
    makes it durable is also what releases the platform chain lock — which the
    sends must NOT be holding, because it serialises every staff action and
    every staff sign-in for as long as the caller's transaction lives
    (`test_no_route_does_slow_work_after_recording_an_action`, and the same
    lesson `admin_anchors.reanchor` learned holding it across a 180-second
    receipt wait).

    WHAT A FAILURE LEAVES BEHIND, at each of the three points:
      · the intent commit fails → no mail, no marker moved, nothing recorded.
      · a send fails or the process dies → the intent row stands and names what
        was attempted; flipped markers stay flipped, the rest stay terminal, and
        pressing again is safe because `forceable_*_alerts` only ever selects
        `email_undeliverable` — a marker already on `email_sent` is out of scope,
        so nothing is mailed twice.
      · the OUTCOME commit fails → the mail has gone and the markers are right,
        and the chain says an override was attempted but not how it ended. That
        is a worse record than a complete one and a far better one than the
        first draft, where the same failure left no audit row at all.

    A single row recording only the outcome was the other option and is what
    this replaces; a single row recording only the intent would keep the chain
    honest but lose how many alerts actually went, which for an override is the
    figure a reviewer wants.
    """
    target = _resend_day(day)
    start = _utc_midnight(target)
    end = _utc_midnight(target + timedelta(days=1))

    # What the override is ABOUT to attempt, counted through the same builders
    # the send uses so the intent cannot describe a different set of rows than
    # the one that moves. Reads only — nothing here may commit, which is the
    # whole point of the ordering below.
    planned_customer = int(db.execute(
        forceable_customer_alerts(select(func.count()).select_from(Notification))
        .where(Notification.created_at >= start,
               Notification.created_at < end)).scalar_one())
    planned_staff = int(db.execute(
        forceable_staff_alerts(select(func.count()).select_from(StaffNotification))
        .where(StaffNotification.created_at >= start,
               StaffNotification.created_at < end)).scalar_one())

    admin_audit.record_admin_action(
        db, staff, "notifications.email_force_send",
        target_type=EMAIL_UNDELIVERABLE, target_id=target.isoformat(),
        detail={"forced": True, "phase": "intent",
                "customer": planned_customer, "staff": planned_staff,
                "planned": planned_customer + planned_staff,
                "limit": FORCE_SEND_LIMIT},
        ip=client_ip(request))
    # ⚠ LOAD-BEARING, AND SAY WHY PRECISELY. Not because the row would otherwise
    # be lost: `send_new_device_alert` commits to release its read transaction
    # BEFORE its network send, so today the first send would flush this row
    # anyway. That is durability by a callee's internals, which is not a
    # property this route owns. Committing here makes it one, and it ends the
    # transaction that holds the platform chain lock before up to
    # FORCE_SEND_LIMIT network sends run -- with no forceable marker the loop
    # body never executes, and then nothing else would end it until the outcome.
    db.commit()

    result = force_send_device_alerts(db, start=start, end=end)

    admin_audit.record_admin_action(
        db, staff, "notifications.email_force_send_result",
        target_type=EMAIL_UNDELIVERABLE, target_id=target.isoformat(),
        detail={"forced": True, "phase": "result", **result},
        ip=client_ip(request))
    db.commit()
    return {"day": target.isoformat(), **result}


# ── L55 · Live proof, every workspace (f5-live-proof.md, Amendment 3, 8) ──────────────────────────────────────────

def _proof_entry(row) -> dict:
    from ..proof import shown_time
    if row is None:
        return {"result": "not_run", "ran_at": None, "evidence": None, "evidence_hash": None}
    return {"result": row.result, "ran_at": shown_time(row.ran_at), "evidence": row.evidence,
            "evidence_hash": row.evidence_hash}


@router.get("/v1/proof")
def staff_proof(
    staff: StaffUser = Depends(require_platform_role("viewer")),
    db: Session = Depends(get_db),
):
    """The platform's three checks and every live workspace's seven, each its newest result, workspaces with a failing
    check first (most failures first), then by name. A workspace with no result yet is listed with `not_run`, so a
    proof job that stopped shows. As the login role, never scoped; `visibility` is `cross_org_visibility`'s status,
    so a role that row-level security would filter reads as blind, not as calm."""
    from ..proof import PLATFORM_CHECKS, WORKSPACE_CHECKS, shown_time
    plat = {r.check_name: r for r in db.execute(
        select(PlatformProofCheck).order_by(PlatformProofCheck.check_name, PlatformProofCheck.ran_at.desc())
        .distinct(PlatformProofCheck.check_name)).scalars()}
    newest: dict = {}
    for r in db.execute(select(ProofCheck).join(Organization, Organization.id == ProofCheck.org_id)
                        .where(Organization.deleted_at.is_(None))
                        .order_by(ProofCheck.org_id, ProofCheck.check_name, ProofCheck.ran_at.desc())
                        .distinct(ProofCheck.org_id, ProofCheck.check_name)).scalars():
        newest.setdefault(r.org_id, {})[r.check_name] = r
    orgs = db.execute(select(Organization.id, Organization.name).where(Organization.deleted_at.is_(None))).all()
    workspaces = []
    for oid, name in orgs:
        mine = newest.get(oid, {})
        checks = {c: _proof_entry(mine.get(c)) for c in WORKSPACE_CHECKS}
        workspaces.append({"org_id": str(oid), "name": name, "checks": checks,
                           "failing": sum(1 for e in checks.values() if e["result"] == "fail")})
    workspaces.sort(key=lambda w: (-w["failing"], (w["name"] or "").lower(), w["org_id"]))
    return {"generated_at": shown_time(datetime.now(timezone.utc)),
            "visibility": cross_org_visibility(db)["status"],
            "platform": [{"check": c, **_proof_entry(plat.get(c))} for c in PLATFORM_CHECKS],
            "workspaces": workspaces}
