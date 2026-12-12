"""L38 · #629 · Set plan's payment-reference check (R2): scoped, keyed on the provider Set plan records under, and
refusing a reference another workspace already holds.

- R2's voided-reference check ran without `app.current_org`. `invoices` is FORCE RLS, so under the confined `foxy_app`
  role it saw nothing and passed. A row of another workspace is invisible to that role whatever the GUC, so the check
  also asks the table's global UNIQUE `(provider, provider_ref)` with an insert that is always rolled back: a conflict
  names a row somewhere.
- It keyed on `VOIDABLE_PROVIDER` where it means the provider Set plan records under: `SET_PLAN_PROVIDER` now, the
  one `record_payment` is called with, and the one the console voids.
- A reference already paid on another workspace wrote no receipt (`record_payment` returns on the row already there)
  while the plan changed. It is refused like a voided one, before anything changes.
"""
from __future__ import annotations

import uuid

import pytest
from fastapi import HTTPException
from sqlalchemy import select, text

from app.db import SessionLocal
from app.models import AdminAction, Invoice, Organization
from app.routers import admin_orgs


@pytest.fixture
def boss(make_staff, staff_login):
    s = make_staff("superadmin")
    return staff_login(s["email"], s["password"])


def _receipt(org_id: str, ref: str, *, status: str = "paid", provider: str = "manual") -> None:
    with SessionLocal() as db:
        db.add(Invoice(org_id=uuid.UUID(org_id), provider=provider, provider_ref=ref, amount_cents=None,
                       currency="usd", status=status))
        db.commit()


def _ref() -> str:
    return f"L38-{uuid.uuid4().hex[:10]}"


def _check_confined(org_id: str, ref: str):
    """The check on a session dropped to the confined role, as a staff path would run under a login role without
    BYPASSRLS. Returns the refusal's detail, or None when it lets the reference through. Rolled back either way."""
    db = SessionLocal()
    try:
        db.execute(text('SET LOCAL ROLE "foxy_app"'))
        org = SimpleOrg(uuid.UUID(org_id))
        try:
            admin_orgs._refuse_a_taken_reference(db, org, ref)
        except HTTPException as e:
            assert e.status_code == 409, e
            return e.detail
        return None
    finally:
        db.rollback()
        db.close()


class SimpleOrg:
    def __init__(self, oid):
        self.id = oid


def _rows(ref: str) -> list:
    with SessionLocal() as db:
        return db.execute(select(Invoice.org_id, Invoice.status).where(Invoice.provider_ref == ref)).all()


def test_set_plan_records_under_the_provider_it_names():
    assert admin_orgs.SET_PLAN_PROVIDER == "manual"
    assert admin_orgs.VOIDABLE_PROVIDER == admin_orgs.SET_PLAN_PROVIDER


def test_under_the_confined_role_another_workspaces_voided_reference_is_refused(make_org):
    a, b = make_org(), make_org()
    ref = _ref()
    _receipt(a["org_id"], ref, status="void")
    assert _check_confined(b["org_id"], ref) == admin_orgs.TAKEN_REFERENCE_DETAIL
    assert _rows(ref) == [(uuid.UUID(a["org_id"]), "void")], "the probe left a row behind"


def test_under_the_confined_role_this_workspaces_voided_reference_is_refused(make_org):
    a = make_org()
    ref = _ref()
    _receipt(a["org_id"], ref, status="void")
    assert _check_confined(a["org_id"], ref) == admin_orgs.VOIDED_REFERENCE_DETAIL


def test_under_the_confined_role_another_workspaces_paid_reference_is_refused(make_org):
    a, b = make_org(), make_org()
    ref = _ref()
    _receipt(a["org_id"], ref)
    assert _check_confined(b["org_id"], ref) == admin_orgs.TAKEN_REFERENCE_DETAIL


def test_under_the_confined_role_a_new_or_own_paid_reference_passes_and_leaves_nothing(make_org):
    a = make_org()
    fresh, own = _ref(), _ref()
    _receipt(a["org_id"], own)
    assert _check_confined(a["org_id"], fresh) is None
    assert _check_confined(a["org_id"], own) is None, "applying the same payment again is idempotent"
    assert _rows(fresh) == [], "the probe's insert was kept"


def test_a_reference_paid_on_another_workspace_is_refused_and_changes_nothing(make_org, boss):
    a, b = make_org(access="pro"), make_org(access="pro")
    ref = _ref()
    assert boss.post(f"/admin/v1/organizations/{a['org_id']}/plan",
                     json={"plan": "pro", "payment_reference": ref}).status_code == 200
    with SessionLocal() as db:
        acts = len(db.execute(select(AdminAction).where(AdminAction.action == "org.plan.set")).scalars().all())
    r = boss.post(f"/admin/v1/organizations/{b['org_id']}/plan", json={"plan": "max", "payment_reference": f" {ref} "})
    assert (r.status_code, r.json()["detail"]) == (409, admin_orgs.TAKEN_REFERENCE_DETAIL), r.text
    with SessionLocal() as db:
        assert db.get(Organization, uuid.UUID(b["org_id"])).plan_tier == "pro", "the plan moved"
        assert len(db.execute(select(AdminAction).where(AdminAction.action == "org.plan.set")).scalars().all()) == acts
    assert _rows(ref) == [(uuid.UUID(a["org_id"]), "paid")]


def test_the_same_workspace_applying_its_own_reference_again_is_still_one_receipt(make_org, boss):
    a = make_org(access="pro")
    ref = _ref()
    for plan in ("pro", "max"):
        r = boss.post(f"/admin/v1/organizations/{a['org_id']}/plan", json={"plan": plan, "payment_reference": ref})
        assert r.status_code == 200, r.text
    assert _rows(ref) == [(uuid.UUID(a["org_id"]), "paid")]


def test_a_processor_receipt_with_the_same_reference_is_not_set_plans(make_org, boss):
    """The UNIQUE is per provider: a Paddle transaction id typed as a hand reference is a different row."""
    a, b = make_org(access="pro"), make_org(access="pro")
    ref = _ref()
    _receipt(a["org_id"], ref, provider="paddle")
    r = boss.post(f"/admin/v1/organizations/{b['org_id']}/plan", json={"plan": "pro", "payment_reference": ref})
    assert r.status_code == 200, r.text
    assert sorted(_rows(ref), key=str) == sorted([(uuid.UUID(a["org_id"]), "paid"), (uuid.UUID(b["org_id"]), "paid")],
                                                 key=str)
