"""L33 · D4 (the owner, 2026-10-28; #581) · staff void a wrong or bounced receipt.

`POST /admin/v1/organizations/{org}/invoices/{id}/void`: superadmin and step-up (as Set plan, the action that writes
such a receipt), a required reason, a row in the staff chain (`admin_actions`, `invoice.void`). Refused for a Stripe
receipt and for one already void. A Paddle receipt (L57 · D5): refused here, where the deployment is not on Paddle
live with a live key; on live it is voided only when Paddle live does not hold its transaction, a test receipt
(`test_l57_paddle_receipts.py`). A refund made in Paddle shows it Refunded instead. Every total reads paid rows, so a
void row leaves `/v1/revenue` and the platform revenue series; the customer's `/v1/invoices` lists it, as void. It
changes the record only: the plan and access stay. `invoices` stays locked in the data browser. A customer cannot
reach the route.
"""
from __future__ import annotations

import uuid

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, text

from app.db import SessionLocal
from app.main import app
from app.models import AdminAction, Invoice, Organization


def _receipt(org_id: str, *, provider: str = "manual", status: str = "paid", cents: int | None = 12_345) -> str:
    with SessionLocal() as db:
        inv = Invoice(org_id=uuid.UUID(org_id), provider=provider, provider_ref=f"ref-{uuid.uuid4().hex[:8]}",
                      amount_cents=cents, currency="usd", status=status)
        db.add(inv)
        db.commit()
        return str(inv.id)


@pytest.fixture
def boss(make_staff, staff_login):
    s = make_staff("superadmin")
    return staff_login(s["email"], s["password"])


def _void(c, org_id: str, inv: str, reason: str = "the bank transfer bounced"):
    return c.post(f"/admin/v1/organizations/{org_id}/invoices/{inv}/void", json={"reason": reason})


def test_void_marks_the_receipt_and_records_the_reason_in_the_staff_chain(make_org, boss):
    org = make_org(access="pro")
    inv = _receipt(org["org_id"])
    with SessionLocal() as db:
        before = db.get(Organization, uuid.UUID(org["org_id"]))
        plan, sub = before.plan_tier, before.subscription_status
    r = _void(boss, org["org_id"], inv)
    assert (r.status_code, r.json()) == (200, {"status": "void", "invoice_id": inv}), r.text
    with SessionLocal() as db:
        assert db.get(Invoice, uuid.UUID(inv)).status == "void"
        a = db.execute(select(AdminAction).where(AdminAction.action == "invoice.void")).scalar_one()
        assert (a.target_type, a.target_id, str(a.target_org_id)) == ("invoice", inv, org["org_id"])
        assert a.detail["reason"] == "the bank transfer bounced" and a.detail["previous_status"] == "paid"
        assert a.seq is not None and a.chain_hash, "not chained"
        after = db.get(Organization, uuid.UUID(org["org_id"]))
        assert (after.plan_tier, after.subscription_status) == (plan, sub), "a void changed access"
    listed = boss.get(f"/admin/v1/organizations/{org['org_id']}/invoices").json()
    row = next(x for x in listed if x["id"] == inv)
    assert row["status"] == "void" and row["void_reason"] == "the bank transfer bounced" and row["voided_by"]
    assert row["voidable"] is False


def test_a_paddle_receipt_and_a_void_one_are_refused_in_words(make_org, boss):
    org = make_org(access="pro")
    paddle = _receipt(org["org_id"], provider="paddle")
    r = _void(boss, org["org_id"], paddle)
    assert r.status_code == 409 and "Paddle" in r.json()["detail"] and "refund" in r.json()["detail"], r.text
    inv = _receipt(org["org_id"])
    assert _void(boss, org["org_id"], inv).status_code == 200
    r = _void(boss, org["org_id"], inv)
    assert (r.status_code, r.json()["detail"]) == (409, "This receipt is already void.")
    with SessionLocal() as db:
        assert db.get(Invoice, uuid.UUID(paddle)).status == "paid"
        assert db.execute(select(AdminAction).where(AdminAction.action == "invoice.void")).scalars().all().__len__() == 1
    rows = {x["id"]: x for x in boss.get(f"/admin/v1/organizations/{org['org_id']}/invoices").json()}
    assert rows[paddle]["voidable"] is False and "Paddle" in rows[paddle]["refusal"]


def test_a_reason_is_required_and_an_open_receipt_is_not_voided(make_org, boss):
    org = make_org(access="pro")
    inv = _receipt(org["org_id"])
    assert _void(boss, org["org_id"], inv, reason="   ").status_code == 422
    opened = _receipt(org["org_id"], status="open")
    r = _void(boss, org["org_id"], opened)
    assert (r.status_code, r.json()["detail"]) == (409, "Only a paid receipt can be voided; this one is open.")


def test_step_up_superadmin_and_the_receipts_own_workspace_are_required(make_org, make_staff, staff_login, boss):
    org, other = make_org(access="pro"), make_org(access="pro")
    inv = _receipt(org["org_id"])
    s = make_staff("superadmin")
    bare = staff_login(s["email"], s["password"], with_step_up=False)
    assert _void(bare, org["org_id"], inv).json()["detail"] == "step_up_required"
    o = make_staff("operator")
    op = staff_login(o["email"], o["password"])
    assert _void(op, org["org_id"], inv).status_code == 403
    assert _void(boss, other["org_id"], inv).status_code == 404, "voided through another workspace"
    with SessionLocal() as db:
        assert db.get(Invoice, uuid.UUID(inv)).status == "paid"


def test_totals_leave_a_void_receipt_out(make_org, boss):
    org = make_org(access="pro")
    inv = _receipt(org["org_id"], cents=50_000)
    rev = boss.get("/admin/v1/revenue").json()["revenue_30d_cents"]
    series = boss.get("/admin/v1/stats/timeseries?metric=revenue&days=7").json()["total"]
    assert _void(boss, org["org_id"], inv).status_code == 200
    assert boss.get("/admin/v1/revenue").json()["revenue_30d_cents"] == rev - 50_000
    assert boss.get("/admin/v1/stats/timeseries?metric=revenue&days=7").json()["total"] == series - 50_000


def test_the_customer_sees_the_row_as_void_not_hidden(make_org, login, boss):
    org = make_org(access="pro")
    inv = _receipt(org["org_id"])
    assert _void(boss, org["org_id"], inv).status_code == 200
    c = login(org["admin_email"], org["admin_password"], with_step_up=False)
    rows = {x["id"]: x for x in c.get("/v1/invoices").json()}
    assert rows[inv]["status"] == "void"


def test_a_customer_cannot_reach_the_void(make_org, login):
    org = make_org(access="pro")
    inv = _receipt(org["org_id"])
    c = login(org["admin_email"], org["admin_password"])
    assert _void(c, org["org_id"], inv).status_code == 401              # a customer session is no staff session
    r = TestClient(app).post(f"/admin/v1/organizations/{org['org_id']}/invoices/{inv}/void",
                             json={"reason": "x"}, headers=org["auth"])
    assert r.status_code in (401, 403)
    with SessionLocal() as db:
        assert db.get(Invoice, uuid.UUID(inv)).status == "paid"


def test_invoices_stay_locked_in_the_data_browser():
    from app.routers import admin_data
    assert "invoices" in admin_data._HARD_LOCKED


def test_set_plan_refuses_a_voided_reference_and_changes_nothing(make_org, boss):
    """L33 rework 1 · R2: `record_payment` keeps one receipt per (provider, reference) and returns on the row already
    there, void included, so Set plan with a voided reference wrote no receipt. It is refused before any change."""
    from app.routers.admin_orgs import VOIDED_REFERENCE_DETAIL
    org = make_org(access="pro")
    oid = org["org_id"]
    assert boss.post(f"/admin/v1/organizations/{oid}/plan", json={"plan": "pro", "payment_reference": "PR-R2"}
                     ).status_code == 200
    with SessionLocal() as db:
        inv = db.execute(select(Invoice).where(Invoice.provider_ref == "PR-R2")).scalar_one()
        plans_before = db.execute(select(AdminAction).where(AdminAction.action == "org.plan.set")).scalars().all()
    assert _void(boss, oid, str(inv.id)).status_code == 200
    r = boss.post(f"/admin/v1/organizations/{oid}/plan", json={"plan": "max", "payment_reference": " PR-R2 "})
    assert (r.status_code, r.json()["detail"]) == (409, VOIDED_REFERENCE_DETAIL), r.text
    with SessionLocal() as db:
        assert db.get(Organization, uuid.UUID(oid)).plan_tier == "pro", "the plan moved"
        assert len(db.execute(select(Invoice).where(Invoice.provider_ref == "PR-R2")).scalars().all()) == 1
        assert len(db.execute(select(AdminAction).where(AdminAction.action == "org.plan.set")).scalars().all()) \
            == len(plans_before), "a refused Set plan was recorded"
    ok = boss.post(f"/admin/v1/organizations/{oid}/plan", json={"plan": "max", "payment_reference": "PR-R2b"})
    assert ok.status_code == 200, ok.text
    with SessionLocal() as db:
        assert db.execute(select(Invoice.status).where(Invoice.provider_ref == "PR-R2b")).scalar_one() == "paid"
        assert db.get(Organization, uuid.UUID(oid)).plan_tier == "max"
