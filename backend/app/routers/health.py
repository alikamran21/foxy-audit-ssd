"""GET /v1/health — the endpoint the desktop app probes on startup.

Returns 200 only for a valid Bearer key (invalid → 401, which the desktop treats
as 'unreachable'). Body is informational; the desktop only checks the status code.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from .. import judge_routing
from ..auth import require_org
from ..models import AuditLog, Organization
from ..db import get_db
from ..rls import cross_org_visibility
from ..config import get_settings

router = APIRouter()
START_TIME = time.time()


def worker_stale_after(s) -> float:
    """#480 · seconds the grading worker's heartbeat may be silent before the worker counts as stale.

    The worker beats while it grades a batch (`worker._grading_pass`: after a row, once `worker._BEAT_EVERY`, five
    seconds, has passed since its last beat, and as the pass ends), so a live worker's longest silence is those five
    seconds and then one row: every judge its org routes to, in turn, each to its timeout, and Qwen's grade is two
    requests. The slack this budget always had, five poll intervals and ten seconds, covers the five. Sized to one
    row, not to a batch, so a dead worker is still caught within about a minute at the defaults. /health/ready and
    the staff console's health page both read it."""
    one_row = s.gemini_timeout + s.openai_timeout + 2 * s.qwen_timeout
    return s.grading_poll_interval * 5 + one_row + 10


def _evaluator_status(settings, routing: judge_routing.JudgeRouting) -> dict:
    """Expose configuration state without pretending it is provider health.

    ⚠ THIS ANSWERED "gemini" UNCONDITIONALLY UNTIL Q3, AND IT WAS A FALSE REPORT
    ABOUT A LIVE SYSTEM. `configured` read gemini's key alone, so a deployment
    running only OpenAI — or, since Q2b, only Qwen — reported
    ``status: "unavailable"`` while its judge was grading every event.

    #1 · AND UNTIL 2026-09-20 IT ANSWERED FROM THE DEPLOYMENT'S KEYS ALONE, WHICH
    IS THE SAME DEFECT ONE LEVEL DOWN. /v1/health is authenticated per org and
    grading is routed per org (`judge_routing.resolve_judge_routing` — the
    worker never consults this function), so an org routed to OpenAI or Qwen on
    its own key was told "gemini" because the platform happened to hold a
    gemini key, and a free-tier org with no key of its own was told
    "configured" about a platform key it is not allowed to spend. The answer
    now comes from the org's RESOLVED routing, mirroring the worker: a provider
    counts as callable when it is selected and, in own mode, its key
    materialised, or, in platform mode, the deployment holds one.

    `provider`, `model`, `status`, `configured` are the legacy shape and now
    describe THIS org's judge, and `routing` is the org's resolved routing.
    `providers` / `models` remain the deployment's platform keys — a fact
    about the box, kept under their original names.
    """
    keyed = {
        name: bool((getattr(settings, f"{name}_api_key", "") or "").strip())
        for name in judge_routing.JUDGE_PROVIDERS
    }
    selected = [name for name in judge_routing.JUDGE_PROVIDERS if name in routing.selected]
    callable_ = {
        name: (keyed[name] if routing.key_mode == "platform" else routing.can_call(name))
        for name in selected
    }
    live = [name for name in selected if callable_[name]]
    primary = live[0] if live else (selected[0] if selected else judge_routing.DEFAULT_PROVIDER)
    return {
        # Platform keys, per provider — a fact about the deployment, kept under
        # the old names for anything that reads them.
        "providers": keyed,
        "models": {name: getattr(settings, f"{name}_model") for name, on in keyed.items() if on},
        # This org's judge, as the worker will route it.
        "routing": {
            "provider": routing.provider,
            "key_mode": routing.key_mode,
            "callable": callable_,
            "problems": dict(routing.problems),
        },
        "provider": primary,
        "model": routing.model_for(primary) or getattr(settings, f"{primary}_model"),
        "status": "configured" if live else "unavailable",
        "configured": bool(live),
        "verdicts_advisory": True,
    }


@router.get("/v1/health")
def health(
    org: Organization = Depends(require_org),
    db: Session = Depends(get_db)
):
    chain_height = db.execute(
        select(func.count()).select_from(AuditLog).where(AuditLog.org_id == org.id)
    ).scalar_one()
    uptime_seconds = int(time.time() - START_TIME)
    
    settings = get_settings()
    return {
        "status": "ok",
        "org": org.name,
        # Legacy per-provider keys. `evaluator.models` above is the one that
        # cannot go stale; these are kept because they predate it, and qwen is
        # added so the body does not report two of three judges.
        "gemini_model": settings.gemini_model if getattr(settings, "gemini_api_key", "") else None,
        "openai_model": (settings.openai_model
                         if getattr(settings, "openai_api_key", "") else None),
        "qwen_model": (settings.qwen_model
                       if getattr(settings, "qwen_api_key", "") else None),
        "evaluator": _evaluator_status(settings, judge_routing.resolve_judge_routing(db, org.id)),
        "chain_height": chain_height,
        "uptime_seconds": uptime_seconds
    }


@router.get("/health/ready")
def ready(db: Session = Depends(get_db)):
    """Unauthenticated readiness probe for orchestrators (compose/k8s): DB
    reachable + the grading worker is alive + the queue backlog. Returns 503 when
    not ready so the platform can restart/alert instead of routing traffic to a
    box whose grading queue is silently stuck."""
    checks: dict = {}
    try:
        db.execute(text("SELECT 1"))
        checks["db"] = "ok"
    except Exception as e:  # pragma: no cover
        return JSONResponse(
            status_code=503,
            content={"status": "not_ready", "checks": {"db": f"error: {e}"}},
        )

    s = get_settings()
    hb = db.execute(
        text("SELECT beat_at FROM worker_heartbeat WHERE id = 1")
    ).scalar_one_or_none()
    # Stale if no beat within one slowest-possible row, plus slack (#480).
    stale_after = worker_stale_after(s)
    if hb is None:
        worker_ok = False
        checks["worker"] = "no heartbeat yet"
    else:
        age = (datetime.now(timezone.utc) - hb).total_seconds()
        worker_ok = age < stale_after
        checks["worker"] = f"last beat {int(age)}s ago" + ("" if worker_ok else " (STALE)")

    # #122 · ASKED BEFORE THE TWO COUNTS BELOW, WHICH ARE THE DEFECT IN
    # MINIATURE. audit_logs carries FORCE RLS and this probe sets no org GUC, so
    # under a role that is neither superuser nor BYPASSRLS they come back 0 and
    # this endpoint reports a perfectly healthy deployment. Inferring it FROM
    # those zeros is impossible — zero pending is the healthy answer most of the
    # time — so the capability is asked directly instead.
    #
    # And the counts are not published when the answer is no. A number that is
    # knowably wrong is worse than a visible failure on this product, and here it
    # may not even be computable: once any transaction on a pooled connection has
    # run set_config('app.current_org', …, true), the GUC resets to '' rather
    # than to unset, and ''::uuid RAISES instead of matching nothing. So the
    # confined failure is silent zeros on a fresh connection and a 500 on a
    # recycled one — measured, both.
    #
    # NOT READY rather than a warning: this is the smoke test the deploy gates
    # on, and a rollback is the right outcome for a change that would make every
    # staff figure silently understated. It is also the recoverable end of the
    # scale — a boot-time assertion would take the API down hard, and a role can
    # be altered under a process that has already started, which a check that
    # only ran at startup would never see.
    rls = cross_org_visibility(db)
    if rls["status"] != "ok":
        checks["rls"] = rls["detail"]
        return JSONResponse(status_code=503,
                            content={"status": "not_ready", "checks": checks})
    checks["rls"] = "ok"

    checks["pending"] = db.execute(
        text("SELECT count(*) FROM audit_logs WHERE grading_status = 'pending'")
    ).scalar_one()
    checks["failed"] = db.execute(
        text("SELECT count(*) FROM audit_logs WHERE grading_status = 'failed'")
    ).scalar_one()

    ok = worker_ok
    return JSONResponse(
        status_code=200 if ok else 503,
        content={"status": "ready" if ok else "not_ready", "checks": checks},
    )
