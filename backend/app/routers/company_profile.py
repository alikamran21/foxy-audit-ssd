"""L66 · F9-1, the Company profile's customer API (foxy-extras `plans/l66-company-profile.md`, Step 0 item 5 and
Amendment 1, M3).

    GET /v1/profile                 a session (everyone views) or an SDK key (codes only)
    GET /v1/profile?at=<ISO time>   a session: the profile as it stood then
    PUT /v1/profile                 the company part; the edit right (`auth.require_profile_editor`)
    PUT /v1/systems/{id}/profile    one declared AI system's part; the edit right; refused on a retired system
    GET /v1/profile/history         a session: every version with its hashes, and whether the chain recomputes

Every write carries `expected_version`, the workspace's newest version the writer read, and is refused with 409
`profile_changed` when someone saved since. Saving the same answers again writes nothing. Each version also writes a
`profile.update` account action naming its scope and version, never an answer (M2).

Reads are exempt from the dashboard lock (`auth._GATE_EXEMPT_READS`), writes are not. Content-blind: categories and
the bounded "other" text the company typed (`company_profile`), never a prompt or a response.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from .. import account_audit, company_profile
from ..auth import require_profile_editor, require_user
from ..db import get_db
from ..models import Organization, User
from .systems import RETIRED, _lock_system, _reader

router = APIRouter()

CHANGED = "The profile was saved by someone else since you opened it. Reload it, then save again."
RETIRED_REFUSAL = "This system is retired, so its profile no longer changes."


class CompanyWrite(BaseModel):
    """The company part. The coarse bounds here keep a body small; `company_profile.clean_company` holds the exact
    ones (the lists, at most five "other" entries of 80 characters)."""
    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=0)
    industry: str | None = Field(default=None, max_length=64)
    industry_other: str | None = Field(default=None, max_length=400)
    rules: list[str] = Field(default_factory=list, max_length=30)
    rules_other: list[str] = Field(default_factory=list, max_length=20)
    regions: list[str] = Field(default_factory=list, max_length=30)
    regions_other: list[str] = Field(default_factory=list, max_length=20)


class SystemWrite(BaseModel):
    """One AI system's part (`company_profile.clean_system` holds the exact bounds)."""
    model_config = ConfigDict(extra="forbid")

    expected_version: int = Field(ge=0)
    use: str | None = Field(default=None, max_length=64)
    use_other: str | None = Field(default=None, max_length=400)
    data_kinds: list[str] = Field(default_factory=list, max_length=40)
    data_kinds_other: list[str] = Field(default_factory=list, max_length=20)
    eu_ai_act_level: str = Field(default="not_stated", max_length=32)


def _clean(fn, body: BaseModel) -> dict:
    try:
        return fn(body.model_dump(exclude={"expected_version"}))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None


def _save(db: Session, user: User, scope: str, system_id, part: dict, expected: int) -> dict:
    try:
        version, changed = company_profile.save(db, org_id=user.org_id, actor_email=user.email, scope=scope,
                                                system_id=system_id, body=part, expected_version=expected)
    except company_profile.Changed as exc:
        db.rollback()
        raise HTTPException(status_code=409, detail={"code": "profile_changed", "message": CHANGED,
                                                     "version": exc.version}) from None
    if changed:
        account_audit.record_account_action(
            db, org_id=user.org_id, actor_email=user.email, action="profile.update",
            target=str(system_id) if system_id else "company", detail={"version": version, "scope": scope})
        db.commit()
    return {"version": version, "changed": changed}


@router.get("/v1/profile", response_model=None)
def read_profile(
    at: datetime | None = Query(default=None),
    reader: tuple[Organization, bool] = Depends(_reader),
    db: Session = Depends(get_db),
):
    """The workspace's Company profile. A session gets the whole profile, now or as it stood at `at`. An SDK key
    gets codes only, now (M3): no "other" text, no person, no time."""
    org, machine = reader
    if machine:
        if at is not None:
            raise HTTPException(status_code=422, detail="an SDK key reads the current profile only")
        return company_profile.machine_view(db, org.id)
    if at is not None and at.tzinfo is None:
        raise HTTPException(status_code=422, detail="at needs a time zone, for example 2026-11-18T00:00:00Z")
    return company_profile.session_view(db, org.id, at)


@router.put("/v1/profile")
def save_company(body: CompanyWrite, user: User = Depends(require_profile_editor), db: Session = Depends(get_db)):
    """Save the company part: industry, the rules that apply, and where data must stay."""
    return _save(db, user, "company", None, _clean(company_profile.clean_company, body), body.expected_version)


@router.put("/v1/systems/{system_id}/profile")
def save_system(system_id: uuid.UUID, body: SystemWrite, user: User = Depends(require_profile_editor),
                db: Session = Depends(get_db)):
    """Save one declared AI system's part: its use, the kinds of data it touches, and its EU AI Act level as the
    company states it. The system's row is locked first, so a retire cannot land between the check and the save."""
    part = _clean(company_profile.clean_system, body)
    system = _lock_system(db, user.org_id, system_id)
    if system.lifecycle_status == RETIRED:
        raise HTTPException(status_code=409, detail=RETIRED_REFUSAL)
    return _save(db, user, "system", system.id, part, body.expected_version)


@router.get("/v1/profile/history")
def profile_history(
    before: int | None = Query(default=None, ge=1),
    limit: int = Query(default=50, ge=1, le=200),
    user: User = Depends(require_user),
    db: Session = Depends(get_db),
):
    """Every saved version, newest first, with the hashes that chain them, and whether the chain recomputes
    (`chain.ok`, `chain.first_broken_version`). Page with `before`, the `next_before` of the last answer."""
    return company_profile.history(db, user.org_id, before=before, limit=limit)
