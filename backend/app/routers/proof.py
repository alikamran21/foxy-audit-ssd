"""GET /v1/proof · L54 · Live proof: the latest result of each check, with its evidence and its hash.

Fourteen entries in a fixed order (`app.proof.CHECKS`): the workspace's own ten from `proof_checks` (posture A, read
in the request's scoped transaction as the confined role) and the platform's four from `platform_proof_checks`. A
check with no result yet is `not_run` with nulls; for a workspace with no records the seven record checks carry
`{"records": 0}`. A recorded `not_run` is a check that could not decide (it raised, or found nothing it may judge
yet, `app.proof`'s docstring), with its time and evidence. Each entry carries the fields `evidence_hash` is taken
over, times in the canonical form, so a reader can recompute it (`app.proof.evidence_hash`). No sentences: the words
are the surfaces'. In `auth._GATE_EXEMPT_READS`, for GET only: a locked workspace still reads the proof of the
records it holds.

L55 · the share link (f5-live-proof.md, section 6.1, 1 and Amendment 3, 3). `GET /proof/{token}` (a page with no
script, served under the middleware's default policy as `/verify/{token}` is) and `GET /v1/proof/shared/{token}`
(JSON) show the workspace's name and, per check, its result, when it ran and its `evidence_hash`: results only, never
the evidence, whose numbers show how busy a customer's AI is (the full evidence is in L63's evidence pack,
`GET /v1/proof/evidence-pack`, an admin's download). The token is the
link's own (`organizations.public_proof_token`), looked up as the login role; the reads then run under `_scope_org`,
the confined role scoped to that workspace, so no query here can reach another workspace's rows. `no-store` (a revoke
works at once), `noindex`, 120 a minute per address, and one 404, the same for a revoked token and an unknown one.
"""

from __future__ import annotations

import html as _html
from datetime import date, datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from ..auth import _scope_org, require_role, resolve_org
from ..db import get_db
from ..models import AuditLog, DeletionReceipt, ExportJob, Organization, PlatformProofCheck, ProofCheck, User
from ..proof import CHECKS, DAILY_CHECKS, PLAIN, PLATFORM_CHECKS, RECORD_CHECKS, RESULT_WORDS, shown_time
from ..schemas import ProofCheckEntry, ProofResponse
from ..staff_access import PAGE_MAX, staff_access
from .logs import limiter          # the app's single Limiter instance
from .verify import VERIFY_RATE

router = APIRouter()

#: The public share routes' limit, per address: the badge's.
SHARED_RATE = "120/minute"
_SHARED_HEADERS = {"Cache-Control": "no-store", "X-Robots-Tag": "noindex", "Referrer-Policy": "no-referrer"}


def _latest(db: Session, model, *where):
    rows = db.execute(select(model).where(*where)
                      .order_by(model.check_name, model.ran_at.desc()).distinct(model.check_name)).scalars().all()
    return {r.check_name: r for r in rows}


@router.get("/v1/proof", response_model=ProofResponse)
@limiter.limit(VERIFY_RATE)
def get_proof(
    request: Request,
    org: Organization = Depends(resolve_org),
    db: Session = Depends(get_db),
):
    records = db.execute(
        select(func.count()).select_from(AuditLog).where(AuditLog.org_id == org.id)
    ).scalar_one()
    mine = _latest(db, ProofCheck, ProofCheck.org_id == org.id)
    platform = _latest(db, PlatformProofCheck)
    checks = []
    for name in CHECKS:
        on_platform = name in PLATFORM_CHECKS
        row = (platform if on_platform else mine).get(name)
        scope, workspace = ("platform", None) if on_platform else ("workspace", str(org.id))
        if row is None:
            evidence = {"records": 0} if name in RECORD_CHECKS and records == 0 else None
            checks.append(ProofCheckEntry(check=name, scope=scope, workspace=workspace, result="not_run",
                                          evidence=evidence))
            continue
        checks.append(ProofCheckEntry(
            check=name, scope=scope, workspace=workspace, result=row.result, ran_at=shown_time(row.ran_at),
            period_start=shown_time(row.period_start), period_end=shown_time(row.period_end), evidence=row.evidence,
            evidence_hash=row.evidence_hash))
    return ProofResponse(records=records, generated_at=shown_time(datetime.now(timezone.utc)), checks=checks)


@router.get("/v1/proof/staff-access")
@limiter.limit(VERIFY_RATE)
def get_staff_access(
    request: Request,
    limit: int = Query(default=30, ge=1, le=PAGE_MAX),
    page: int = Query(default=1, ge=1, description="1-indexed page"),
    org: Organization = Depends(resolve_org),
    db: Session = Depends(get_db),
):
    """L55 · what Foxy staff changed in this workspace (`app.staff_access`): newest first, "Foxy staff (<role>)", what
    was changed, what it touched and when; never who, from where, or the row. Changes only, never views, from
    `record_starts`. Under `/v1/proof`, so GET-exempt: a locked workspace still sees it."""
    return staff_access(db, org.id, limit=limit, page=page)


# ── L62 · the two lists beside staff access (f5-live-proof.md, section 8.2, 3 and 4; Amendment 10, 9) ─────────────

#: Record speed: the days answered by default, and the most a caller may ask for.
SPEED_DAYS_DEFAULT = 30
SPEED_DAYS_MAX = 90

#: Per UTC day of the last `:days` (by `created_at`, the server's arrival time), every day present: the records, those
#: stamped by the SDK later than their arrival (a clock ahead) and those with no SDK time, both left out of the
#: percentiles, and the median and 95th percentile of `created_at - occurred_at` in whole milliseconds (no floats:
#: the canonical form refuses them). `foxy doctor`'s test records are left out of all of it. The first day starts at
#: 00:00 UTC in any session: `CAST(:first AS timestamp) AT TIME ZONE 'UTC'` (a date there read the session's zone
#: twice and began hours late west of UTC; rework 1, Amendment 11, 5). L63 · and the last day ends at 24:00 UTC (the
#: evidence pack asks for a period that may end before today).
_SPEED_SQL = text("""
    WITH d AS (SELECT generate_series(CAST(:first AS date), CAST(:last AS date), interval '1 day')::date AS day),
         r AS (SELECT (created_at AT TIME ZONE 'UTC')::date AS day,
                      extract(epoch FROM created_at - occurred_at) AS s, occurred_at IS NULL AS untimed
                 FROM audit_logs
                WHERE org_id = :o AND created_at >= CAST(:first AS timestamp) AT TIME ZONE 'UTC'
                  AND created_at < CAST(:after AS timestamp) AT TIME ZONE 'UTC'
                  AND policy_tag IS DISTINCT FROM :doctor)
    SELECT d.day, count(r.day) AS records,
           count(*) FILTER (WHERE r.s < 0) AS stamped_after_arrival,
           count(*) FILTER (WHERE r.untimed) AS without_client_time,
           round(1000 * percentile_cont(0.5) WITHIN GROUP (ORDER BY r.s) FILTER (WHERE r.s >= 0)) AS median_ms,
           round(1000 * percentile_cont(0.95) WITHIN GROUP (ORDER BY r.s) FILTER (WHERE r.s >= 0)) AS p95_ms
      FROM d LEFT JOIN r ON r.day = d.day
     GROUP BY d.day ORDER BY d.day
""")


def record_speed(db: Session, org_id, *, days: int, now: datetime) -> dict:
    """L62 · D9.2 · how long this workspace's records took to arrive, per UTC day, newest last. Computed on request
    from `audit_logs`; numbers only, never pass or fail. The time includes any time the customer's computer held a
    record (the SDK's spool), so it is not a measure of this service alone, and uptime is not measured here."""
    last = now.astimezone(timezone.utc).date()
    first = last - timedelta(days=days - 1)
    return {"days": days, "generated_at": shown_time(now), "items": _speed_items(db, org_id, first, last, now)}


def _speed_items(db: Session, org_id, first: date, last: date, now: datetime) -> list[dict]:
    from ..proof import DOCTOR_TAG
    today = now.astimezone(timezone.utc).date()
    rows = db.execute(_SPEED_SQL, {"o": org_id, "first": first, "last": last, "after": last + timedelta(days=1),
                                   "doctor": DOCTOR_TAG}).all()
    return [{"day": r.day.isoformat(), "so_far": r.day == today, "records": int(r.records),
             "median_ms": int(r.median_ms) if r.median_ms is not None else None,
             "p95_ms": int(r.p95_ms) if r.p95_ms is not None else None,
             "stamped_after_arrival": int(r.stamped_after_arrival),
             "without_client_time": int(r.without_client_time)} for r in rows]


@router.get("/v1/proof/record-speed")
@limiter.limit(VERIFY_RATE)
def get_record_speed(
    request: Request,
    days: int = Query(default=SPEED_DAYS_DEFAULT, ge=1, le=SPEED_DAYS_MAX),
    org: Organization = Depends(resolve_org),
    db: Session = Depends(get_db),
):
    """L62 · record speed (`record_speed`). Under `/v1/proof`, so GET-exempt; not on the share link."""
    return record_speed(db, org.id, days=days, now=datetime.now(timezone.utc))


def deletion_receipts(db: Session, org_id, *, limit: int = 30, page: int = 1) -> dict:
    """L62 · this workspace's deletion receipts, newest day first, then by kind, paged: one per kind and UTC day
    (rework 1, Amendment 11, 1), with how many rows the day's passes removed, and the newest pass's period, cutoff and
    time. Never an id of a removed row."""
    limit = max(1, min(int(limit), PAGE_MAX))
    page = max(1, int(page))
    where = (DeletionReceipt.org_id == org_id,)
    total = db.execute(select(func.count()).select_from(DeletionReceipt).where(*where)).scalar_one()
    rows = db.execute(select(DeletionReceipt).where(*where)
                      .order_by(DeletionReceipt.day.desc(), DeletionReceipt.kind)
                      .offset((page - 1) * limit).limit(limit)).scalars().all()
    items = [{"kind": r.kind, "day": r.day.isoformat(), "removed": int(r.removed), "period_days": r.period_days,
              "cutoff": shown_time(r.cutoff), "at": shown_time(r.purged_at)} for r in rows]
    return {"items": items, "total": int(total), "page": page, "limit": limit}


@router.get("/v1/proof/deletion-receipts")
@limiter.limit(VERIFY_RATE)
def get_deletion_receipts(
    request: Request,
    limit: int = Query(default=30, ge=1, le=PAGE_MAX),
    page: int = Query(default=1, ge=1, description="1-indexed page"),
    org: Organization = Depends(resolve_org),
    db: Session = Depends(get_db),
):
    """L62 · what the purges removed of this workspace (`deletion_receipts`), a list, never pass or fail. Under
    `/v1/proof`, so GET-exempt; not on the share link."""
    return deletion_receipts(db, org.id, limit=limit, page=page)


# ── L63 · the evidence pack (f5-live-proof.md, section 10.4, 3 and Amendment 13, 2 and 6) ────────────────────────

#: Two a minute per address (Amendment 13, 2): a full 400 days takes about 6 s and 125 MB to build on the PC.
PACK_RATE = "2/minute"


def _day_param(value: str | None, name: str) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise HTTPException(status_code=422, detail=f"{name} is a day, written YYYY-MM-DD")


@router.get("/v1/proof/evidence-pack")
@limiter.limit(PACK_RATE)
def get_evidence_pack(
    request: Request,
    from_: str | None = Query(default=None, alias="from", description="the first day, YYYY-MM-DD"),
    to: str | None = Query(default=None, description="the last day, YYYY-MM-DD"),
    admin: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    """L63 · the evidence pack (`app.evidence_pack`): a workspace admin's zip of the sealed days asked for, by default
    the last 30, at most 400; a period reaching past the sealed days is held to them, and the manifest names both. A
    session only (never the SDK key), never on the share link; under `/v1/proof`, so GET-exempt: a lock does not
    withhold the proof the workspace holds. After the pack is built the route records it in export history
    (`evidence_pack`, with the days it covers) and the account's actions; `POST /v1/exports` cannot."""
    from .. import account_audit, evidence_pack
    now = datetime.now(timezone.utc)
    first_asked, last_asked = _day_param(from_, "from"), _day_param(to, "to")
    if first_asked and last_asked and first_asked > last_asked:
        raise HTTPException(status_code=422, detail="from is after to")
    if first_asked and last_asked and (last_asked - first_asked).days + 1 > evidence_pack.DAYS_MAX:
        raise HTTPException(status_code=422, detail=f"a pack holds at most {evidence_pack.DAYS_MAX} days")
    sealed = evidence_pack.sealed_range(db, admin.org_id)
    if sealed is None:
        raise HTTPException(status_code=404, detail="no day is sealed yet: each day is sealed after it ends (UTC)")
    last = min(last_asked or sealed[1], sealed[1])
    first = max(first_asked or last - timedelta(days=evidence_pack.DAYS_DEFAULT - 1), sealed[0],
                last - timedelta(days=evidence_pack.DAYS_MAX - 1))
    if first > last:
        raise HTTPException(status_code=422, detail=f"no sealed day in that period: the sealed days run from "
                                                    f"{sealed[0].isoformat()} to {sealed[1].isoformat()}")
    org = db.get(Organization, admin.org_id)
    speed = {"first": first.isoformat(), "last": last.isoformat(), "generated_at": shown_time(now),
             "items": _speed_items(db, admin.org_id, first, last, now)}
    data = evidence_pack.build(db, admin.org_id, name=org.name if org else None, first=first, last=last, now=now,
                               requested=(from_, to), speed=speed)
    db.add(ExportJob(org_id=admin.org_id, requested_by=admin.email, type="evidence_pack",
                     params={"date_from": first.isoformat(), "date_to": last.isoformat()}, status="completed",
                     created_at=now, completed_at=now))
    account_audit.record_account_action(db, org_id=admin.org_id, actor_email=admin.email, action="export.create",
                                        target="evidence_pack")
    db.commit()
    name = evidence_pack.FILENAME.format(first=first.isoformat(), last=last.isoformat())
    return Response(content=data, media_type="application/zip",
                    headers={"Content-Disposition": f'attachment; filename="{name}"', "Cache-Control": "no-store"})


# ── L55 · the share link ──────────────────────────────────────────────────────────────────────────────────────────

def _shared_org(db: Session, token: str) -> Organization | None:
    """The live workspace whose share link this is, read as the login role (the token is the only key)."""
    if not token or len(token) > 64:
        return None
    return db.execute(select(Organization).where(Organization.public_proof_token == token,
                                                 Organization.deleted_at.is_(None))).scalar_one_or_none()


def shared_results(db: Session, org: Organization) -> list[dict]:
    """Each check's result, time and hash for `org`, read as the confined role scoped to it. Nothing else."""
    _scope_org(db, org.id)
    mine = _latest(db, ProofCheck, ProofCheck.org_id == org.id)
    platform = _latest(db, PlatformProofCheck)
    out = []
    for name in CHECKS:
        on_platform = name in PLATFORM_CHECKS
        row = (platform if on_platform else mine).get(name)
        out.append({"check": name, "scope": "platform" if on_platform else "workspace",
                    "result": row.result if row is not None else "not_run",
                    "ran_at": shown_time(row.ran_at) if row is not None else None,
                    "evidence_hash": row.evidence_hash if row is not None else None})
    return out


@router.get("/v1/proof/shared/{token}")
@limiter.limit(SHARED_RATE)
def shared_proof_json(token: str, request: Request, db: Session = Depends(get_db)):
    """The share link as JSON (no auth): the workspace's name, when this was generated, and per check its result,
    time and `evidence_hash`. Results only."""
    org = _shared_org(db, token)
    if org is None:
        return JSONResponse({"detail": "unknown proof link"}, status_code=404, headers=_SHARED_HEADERS)
    body = {"workspace": org.name, "generated_at": shown_time(datetime.now(timezone.utc)),
            "checks": shared_results(db, org)}
    return JSONResponse(body, headers=_SHARED_HEADERS)


_PAGE_STYLE = """
:root{--bg:#f5efe6;--card:#fbf6ee;--ink:#2b2117;--muted:#6f6150;--fox:#b4530a;--line:#e3d4bc;
--ok:#17763f;--okbg:#e3f1e6;--bad:#a8261b;--badbg:#f8e1dc;--grey:#5f574d;--greybg:#ece5da}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,
Helvetica,Arial,sans-serif;padding:24px 16px;line-height:1.5}
main{max-width:720px;margin:0 auto;background:var(--card);border:1px solid var(--line);border-radius:18px;padding:28px 24px}
.brand{font-weight:800;color:var(--fox);font-size:15px}
h1{font-size:22px;margin:16px 0 4px;overflow-wrap:anywhere}
.sub{color:var(--muted);font-size:13.5px;margin:0 0 18px}
ul{list-style:none;margin:0;padding:0;border-top:1px solid var(--line)}
li{padding:12px 0;border-bottom:1px solid var(--line)}
.row{display:flex;flex-wrap:wrap;gap:6px 12px;align-items:baseline;justify-content:space-between}
.what{font-weight:650;font-size:14.5px}
.chip{font-size:12.5px;font-weight:700;border-radius:999px;padding:1px 9px;white-space:nowrap;border:1px solid currentColor}
.pass{color:var(--ok);background:var(--okbg)}.fail{color:var(--bad);background:var(--badbg)}
.not_run,.not_configured{color:var(--grey);background:var(--greybg)}
.meta{color:var(--muted);font-size:12.5px;margin-top:4px}
.hash{font-family:ui-monospace,Consolas,'DejaVu Sans Mono',monospace;font-size:11.5px;overflow-wrap:anywhere}
.tag{font-size:11.5px;color:var(--muted);border:1px solid var(--line);border-radius:6px;padding:0 6px;margin-left:6px;white-space:nowrap}
.foot{color:var(--muted);font-size:12px;margin-top:18px}
a{color:var(--fox)}
"""


def _page(title: str, inner: str) -> str:
    return (f'<!doctype html><html lang="en"><head><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width,initial-scale=1">'
            f'<meta name="robots" content="noindex"><title>{title}</title><style>{_PAGE_STYLE}</style></head>'
            f'<body><main><div class="brand">Foxy Audit</div>{inner}</main></body></html>')


#: One answer for a revoked link and an unknown one, so neither tells the other apart.
_NOT_ACTIVE = _page("Proof link not active · Foxy Audit",
                    '<h1>This proof link is not active</h1><p class="sub">The workspace that shared it may have '
                    'turned it off, or the address is not complete. Ask them for a new link.</p>')


def _when(iso: str | None) -> str:
    """A canonical time (`2026-11-09T05:00:00Z`) as the page says it: `2026-11-09 05:00 UTC`."""
    return f"{iso[:10]} {iso[11:16]} UTC" if iso else ""


def _check_item(c: dict) -> str:
    # L63 · a check recorded once a day says so on its line (Amendment 13); the page's sentence says every hour
    daily = "once a day, last " if c["check"] in DAILY_CHECKS else ""
    when = f"Checked {daily}{_when(c['ran_at'])}" if c["ran_at"] else "No result recorded yet"
    tag = '<span class="tag">Foxy platform</span>' if c["scope"] == "platform" else ""
    hashline = (f'<div class="meta">Evidence hash (SHA-256) <span class="hash">{c["evidence_hash"]}</span></div>'
                if c["evidence_hash"] else "")
    return (f'<li><div class="row"><span class="what">{_html.escape(PLAIN[c["check"]])}{tag}</span>'
            f'<span class="chip {c["result"]}">{RESULT_WORDS[c["result"]]}</span></div>'
            f'<div class="meta">{when}</div>{hashline}</li>')


@router.get("/proof/{token}")
@limiter.limit(SHARED_RATE)
def shared_proof_page(token: str, request: Request, db: Session = Depends(get_db)):
    """The share link as a page (no auth, no script): what the JSON holds, in plain words."""
    org = _shared_org(db, token)
    if org is None:
        return HTMLResponse(_NOT_ACTIVE, status_code=404, headers=_SHARED_HEADERS)
    checks = shared_results(db, org)
    name = _html.escape(org.name or "This workspace")
    generated = _when(shown_time(datetime.now(timezone.utc)))
    inner = (f'<h1>{name}</h1><p class="sub">Live proof: Foxy Audit checks this workspace\'s audit trail every hour. '
             f'Each line is the newest result of one check. As of {generated}.</p>'
             f'<ul>{"".join(_check_item(c) for c in checks)}</ul>'
             '<p class="foot">Results only. The evidence each check judged by stays with the workspace; its SHA-256 '
             'hash is shown so the workspace\'s auditor can match it against the exported result. Lines marked Foxy '
             'platform are checks of the service itself, the same for every workspace. Learn how it works at '
             '<a href="https://foxyaudit.tech" rel="noopener">foxyaudit.tech</a>.</p>')
    return HTMLResponse(_page(f"{name} · Live proof · Foxy Audit", inner), headers=_SHARED_HEADERS)
