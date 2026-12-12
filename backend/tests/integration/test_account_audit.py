"""P2 · §D/§H/§E — account audit log, full/GDPR export, invoice PDF link.

Audit rows are written atomically with the mutation, admin-only + org-isolated;
export returns a content-blind bundle; the invoice link degrades gracefully.
"""
from __future__ import annotations

import uuid

from app.db import SessionLocal
from app.models import User


def _uid(org_id, email):
    db = SessionLocal()
    try:
        return str(db.query(User).filter(User.org_id == org_id, User.email == email).one().id)
    finally:
        db.close()


# ── audit log ──────────────────────────────────────────────────────────────

def test_mutations_are_audited_and_listed(make_org, add_user, login):
    org = make_org(access="pro")
    add_user(org["org_id"], "m@corp.com", "memberpass1", role="member")
    mid = _uid(org["org_id"], "m@corp.com")
    c = login(org["admin_email"], org["admin_password"])
    c.post("/v1/keys", json={"name": "audited-key"})
    c.post(f"/v1/auth/users/{mid}/role", json={"role": "admin"})
    actions = {a["action"] for a in c.get("/v1/account/audit").json()}
    assert "key.create" in actions and "member.role_change" in actions


def test_audit_requires_admin(make_org, add_user, login):
    org = make_org(access="demo")
    add_user(org["org_id"], "member2@corp.com", "memberpass1", role="member")
    c = login("member2@corp.com", "memberpass1")
    assert c.get("/v1/account/audit").status_code == 403


def test_audit_is_tenant_isolated(make_org, login):
    org_a = make_org(access="pro")
    org_b = make_org(access="pro")
    login(org_b["admin_email"], org_b["admin_password"]).post("/v1/keys", json={"name": "b-key"})
    ca = login(org_a["admin_email"], org_a["admin_password"])
    ca.post("/v1/keys", json={"name": "a-key"})
    targets = [a.get("target") for a in ca.get("/v1/account/audit").json()]
    assert "a-key" in targets and "b-key" not in targets


# ── full / GDPR export ─────────────────────────────────────────────────────

def test_account_export_bundle(make_org, login):
    org = make_org(access="demo")
    c = login(org["admin_email"], org["admin_password"])
    r = c.get("/v1/account/export")
    assert r.status_code == 200 and "attachment" in r.headers.get("content-disposition", "")
    b = r.json()
    for k in ("organization", "users", "policy", "api_keys", "invoices", "anchors", "ledger"):
        assert k in b
    assert any(u["email"] == org["admin_email"] for u in b["users"])


def test_export_requires_admin(make_org, add_user, login):
    org = make_org(access="demo")
    add_user(org["org_id"], "m3@corp.com", "memberpass1", role="member")
    c = login("m3@corp.com", "memberpass1")
    assert c.get("/v1/account/export").status_code == 403


# ── invoice link ───────────────────────────────────────────────────────────

def test_invoice_link_degrades_without_stripe(make_org, login):
    org = make_org()
    c = login(org["admin_email"], org["admin_password"])
    # billing unconfigured locally -> 503 before any lookup
    r = c.get(f"/v1/invoices/{uuid.uuid4()}/link")
    assert r.status_code == 503


def test_invoice_link_requires_login(client):
    assert client.get(f"/v1/invoices/{uuid.uuid4()}/link").status_code == 401


# ── #506 · the invoice link once Stripe is configured ─────────────────────────

def _stripe_configured(monkeypatch):
    """A Stripe key set, and a stand-in `stripe` module that counts calls and never reaches the network."""
    import sys
    import types

    from app.config import get_settings
    monkeypatch.setattr(get_settings(), "stripe_secret_key", "sk_test_not_a_real_key")
    calls = []
    fake = types.ModuleType("stripe")
    fake.Invoice = types.SimpleNamespace(
        retrieve=lambda iid: calls.append(iid) or {"hosted_invoice_url": f"https://invoice.example/{iid}"})
    monkeypatch.setitem(sys.modules, "stripe", fake)
    return calls


def _receipt(org_id, *, stripe_invoice_id=None):
    from app import billing_state
    from app.models import Invoice, Organization
    with SessionLocal() as db:
        org = db.get(Organization, uuid.UUID(str(org_id)))
        billing_state.record_payment(db, org, provider="manual", reference=f"ref-{uuid.uuid4().hex[:8]}")
        db.flush()
        inv = db.query(Invoice).filter(Invoice.org_id == org.id).order_by(Invoice.created_at.desc()).first()
        inv.stripe_invoice_id = stripe_invoice_id
        db.commit()
        return str(inv.id)


def test_a_receipt_stripe_never_issued_is_404_before_any_stripe_call(make_org, login, monkeypatch):
    """#506 · a manual (or Paddle) receipt has no Stripe invoice id: it was retrieved as None and answered 502."""
    calls = _stripe_configured(monkeypatch)
    org = make_org(access="pro")
    iid = _receipt(org["org_id"])
    c = login(org["admin_email"], org["admin_password"])
    r = c.get(f"/v1/invoices/{iid}/link")
    assert r.status_code == 404, r.text
    assert calls == []


def test_the_invoice_link_is_rate_limited_like_its_neighbours(make_org, login, monkeypatch):
    """#506 · exempt from the dashboard lock on purpose (a remedy), and each call reaches Stripe: 10 a minute."""
    calls = _stripe_configured(monkeypatch)
    org = make_org(access="pro")
    iid = _receipt(org["org_id"], stripe_invoice_id="in_test_1")
    c = login(org["admin_email"], org["admin_password"])
    codes = [c.get(f"/v1/invoices/{iid}/link").status_code for _ in range(11)]
    assert codes[:10] == [200] * 10 and codes[10] == 429, codes
    assert len(calls) == 10
