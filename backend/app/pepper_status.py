"""Which API-key pepper each active key is under (#417, IR-12). READ-ONLY.

    python -m app.pepper_status        # from backend/, or in the foxy-backend container

Run it during an API_KEY_PEPPER rotation (deploy/SECRET_ROTATION_RUNBOOK.md) to
decide when PREVIOUS_API_KEY_PEPPER can be retired. It counts the ACTIVE
`api_keys` — status 'active' and not past their expiry, the keys that can still
authenticate — by the pepper their hash was made under:

  current    stamped with API_KEY_PEPPER's id.
  previous   stamped with PREVIOUS_API_KEY_PEPPER's id. Still authenticates by
             its candidate hash, and is re-hashed onto the current pepper by its
             next ingest. Retiring the previous pepper ends it.
  unstamped  hashed before 0082 (`pepper_id` NULL), under whichever pepper was
             current then. Its next authentication stamps it.
  unknown    stamped with an id that matches neither pepper: made under a pepper
             this deployment no longer holds, so it can no longer authenticate.

and names the orgs that hold an active key NOT on the current pepper, so the
operator knows whom a retirement hits before it happens.

It prints counts and org ids only: no key, no hash, no pepper, no pepper id.
`api_keys` carries no RLS, so a plain SELECT reads every org's keys.
"""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import or_, select

from .auth import pepper_id
from .config import get_settings
from .db import SessionLocal
from .models import ApiKey

_BUCKETS = ("current", "previous", "unstamped", "unknown")


def summarize() -> dict:
    """The counts by bucket, and per org the keys that are not on the current
    pepper. Returns plain data; `main` is the only thing that prints."""
    settings = get_settings()
    current = pepper_id(settings.api_key_pepper)
    previous = (pepper_id(settings.previous_api_key_pepper)
                if settings.previous_api_key_pepper else None)
    db = SessionLocal()
    try:
        rows = db.execute(
            select(ApiKey.org_id, ApiKey.pepper_id).where(
                ApiKey.status == "active",
                or_(ApiKey.expires_at.is_(None),
                    ApiKey.expires_at > datetime.now(timezone.utc)))
        ).all()
    finally:
        db.close()

    counts = dict.fromkeys(_BUCKETS, 0)
    behind: dict[str, dict[str, int]] = {}
    for org_id, stamped in rows:
        if stamped is None:
            bucket = "unstamped"
        elif stamped == current:
            bucket = "current"
        elif stamped == previous:
            bucket = "previous"
        else:
            bucket = "unknown"
        counts[bucket] += 1
        if bucket != "current":
            per_org = behind.setdefault(str(org_id), dict.fromkeys(_BUCKETS[1:], 0))
            per_org[bucket] += 1
    return {**counts,
            "rotation_open": previous is not None,
            "orgs_not_on_current": sorted(behind),
            "by_org": behind}


def main() -> int:
    report = summarize()
    print("API-key pepper status: active keys (status 'active', not expired)")
    print(f"  PREVIOUS_API_KEY_PEPPER  {'set (a rotation is open)' if report['rotation_open'] else 'not set'}")
    for bucket in _BUCKETS:
        print(f"  {bucket:<10} {report[bucket]:>8}")
    if not report["orgs_not_on_current"]:
        print("Every active key is on the current pepper.")
        return 0
    print(f"Orgs holding an active key not on the current pepper "
          f"({len(report['orgs_not_on_current'])}):")
    for org_id in report["orgs_not_on_current"]:
        per_org = report["by_org"][org_id]
        detail = "  ".join(f"{b}={per_org[b]}" for b in _BUCKETS[1:] if per_org[b])
        print(f"  {org_id}  {detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
