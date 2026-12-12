"""The grants a test workspace can carry, each the row a production path writes.

pre-paddle-B rework 1 (candidate 6). `make_org` and `org_like_production` used to
make every workspace with `approval_status="approved"` and no trial window: an
open-ended grant that only `scripts/seed_org.py` writes and that P2 can never
lock, so the suite ran on a state production does not hold. They now make what
production holds, a free workspace nobody approved (locked), and a test that needs
a working workspace asks for the grant its workspace would really have:

* ``"demo"``: staff pressed Approve demo. ``billing_state.approve_demo``, the
  console's own helper: approved, 7 days from now, the free tier and its quota.
* ``"pro"``, ``"max"``, ``"premium"``: a paid tier, as a purchase or staff's Set
  plan leaves it: the tier, ``active``, the tier's quota, no trial. Neither the
  processor's subscription id nor Set plan's ``staff_grant`` (#564) is written, so
  with the card gate armed this is the workspace it still locks: a one-time
  payment, with no subscription to prove a card.
* ``"evaluation"``: a live evaluation offer, as redeeming a code leaves it:
  ``premium``, credits, a window, no monthly quota, and ``staff_grant``.

Every one of them can be locked by the rules a real one meets (day 7, a failed
payment, the window's end), which is the point.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from app import billing_state
from app.config import get_settings
from app.db import SessionLocal
from app.models import Organization

GRANTS = ("demo", "pro", "max", "premium", "evaluation")


def grant_access(org_id, access: str | None) -> None:
    """Give the workspace `access` (one of `GRANTS`), or leave it locked for None."""
    if access is None:
        return
    if access not in GRANTS:
        raise ValueError(f"unknown grant {access!r}: one of {GRANTS} or None")
    now = datetime.now(timezone.utc)
    s = get_settings()
    with SessionLocal() as db:
        org = db.get(Organization, uuid.UUID(str(org_id)))
        if access == "demo":
            billing_state.approve_demo(org, now)
        elif access == "evaluation":
            org.plan_tier = "premium"
            org.monthly_log_quota = None
            org.evaluation_offer_id = f"fixture-evaluation-{uuid.uuid4().hex[:8]}"
            org.evaluation_credit_limit = 10_000
            org.evaluation_credits_used = 0
            org.evaluation_ends_at = now + timedelta(days=14)
            billing_state.grant_by_staff(org)   # #586 · the app's one writer of the grant
        else:
            org.plan_tier = access
            org.subscription_status = "active"
            org.monthly_log_quota = s.quota_for(access)
            billing_state.end_trial(org)
            billing_state.end_grant(org)        # #586 · as a purchase ends an earlier grant
        db.commit()
