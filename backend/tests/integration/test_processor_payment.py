"""#586 · `billing_state.on_processor_payment`: what a processor's money ends, in one call, on a real row.

A workspace that pays is no longer on an evaluation (its exit recorded in the account trail, register #57), on a trial
clock or waiting as a demo applicant (register #101), nor exempt from the card gate as a staff grant (#564). The
three purchase paths call this; `test_processor_payment_helper.py` holds that from the source.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from app import billing_state
from app.db import SessionLocal
from app.models import AccountAction, Organization
from tests.integration.access_grants import grant_access


def _org(org_id) -> Organization:
    db = SessionLocal()
    try:
        return db.get(Organization, uuid.UUID(str(org_id)))
    finally:
        db.close()


def test_a_processor_payment_ends_the_evaluation_the_trial_the_application_and_the_grant(make_org):
    org = make_org(access="evaluation")
    db = SessionLocal()
    try:
        row = db.get(Organization, uuid.UUID(org["org_id"]))
        offer = row.evaluation_offer_id
        row.trial_ends_at = datetime.now(timezone.utc) + timedelta(days=3)
        row.approval_status = "pending"
        assert row.staff_grant is True and offer
        billing_state.on_processor_payment(db, row, via="paddle_purchase")
        db.commit()
        trail = db.query(AccountAction).filter(AccountAction.org_id == row.id,
                                               AccountAction.action == "billing.evaluation_ended").all()
    finally:
        db.close()
    after = _org(org["org_id"])
    assert (after.evaluation_offer_id, after.evaluation_ends_at, after.trial_ends_at, after.approval_status,
            after.staff_grant) == (None, None, None, None, False)
    assert len(trail) == 1 and trail[0].target == offer and trail[0].detail == {"via": "paddle_purchase"}


def test_the_test_helper_ends_an_earlier_grant_as_a_purchase_does(make_org):
    """`grant_access(…, "pro")` stands for a purchase or Set plan; after a demo grant it left `staff_grant` set,
    where the app's purchase paths clear it."""
    org = make_org(access="demo")
    assert _org(org["org_id"]).staff_grant is True
    grant_access(org["org_id"], "pro")
    assert _org(org["org_id"]).staff_grant is False
