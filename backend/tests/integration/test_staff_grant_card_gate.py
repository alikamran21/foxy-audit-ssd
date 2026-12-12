"""#564 · with the card gate armed, a staff grant still opens the dashboard.

`grandfathered` exempted a workspace from the card gate only for a processor
subscription id, an unset cutoff, or a creation date before the cutoff. Every
staff grant writes a plan or a window and no subscription id: Set plan (an invoice
customer, register #95's own case), Approve demo, Extend trial, and an evaluation
offer at signup and at redeem. So with the gate armed, each of those workspaces,
created after the cutoff, was locked for a card nobody asked them for, against the
"No card" copy on the sale pages.

The owner's decision (2026-10-15): a flag every staff grant sets,
`organizations.staff_grant`, which the card gate exempts. Each grant below runs
through its real route with the gate armed (`REQUIRE_CARD_ON_FILE` on, a cutoff
before every workspace here), and the controls prove the gate is armed rather
than off: a plain new free workspace meets the card condition, and a paid
workspace with no subscription and no grant (a one-time payment) is locked by it.
"""

from __future__ import annotations

import uuid

import bcrypt
import pytest

from app import billing_state
from app.config import get_settings
from app.db import SessionLocal
from app.models import EvaluationCampaign, Organization, User

#: Before every workspace a test makes, so none is exempt by its creation date.
CUTOFF = "2026-01-01T00:00:00+00:00"
CODE = "STAFF-GRANT-CARD-GATE-01"


@pytest.fixture
def gate_armed(monkeypatch):
    monkeypatch.setattr(get_settings(), "require_card_on_file", True)
    monkeypatch.setattr(get_settings(), "card_gate_grandfather_before", CUTOFF)


def _row(org_id) -> Organization:
    with SessionLocal() as db:
        return db.get(Organization, uuid.UUID(str(org_id)))


def _patch(org_id, **fields) -> None:
    with SessionLocal() as db:
        org = db.get(Organization, uuid.UUID(str(org_id)))
        for key, value in fields.items():
            setattr(org, key, value)
        db.commit()


def _campaign() -> None:
    from app.routers.billing import _offer_code_hash
    with SessionLocal() as db:
        db.add(EvaluationCampaign(
            offer_id="card-gate-offer", label="Card gate offer", code_hash=_offer_code_hash(CODE),
            credits=250, duration_days=30, max_redemptions=5, status="active"))
        db.commit()


def _opens(login, email, password) -> None:
    """The dashboard answers: a route behind the lock, not an exempt one."""
    r = login(email, password).get("/v1/logs")
    assert r.status_code == 200, (r.status_code, r.text)


def _staff(make_staff, staff_login):
    s = make_staff("superadmin")
    return staff_login(s["email"], s["password"])


# ══ the controls: the gate is armed ══════════════════════════════════════════

def test_a_plain_new_free_workspace_meets_the_card_condition_and_stays_locked(make_org, login, gate_armed):
    """Nobody granted it anything: the card gate would lock it, and the dashboard is
    locked (by the approval rule, which speaks first)."""
    org = make_org()
    row = _row(org["org_id"])
    assert row.staff_grant is False
    assert billing_state.card_lock(row).reason == billing_state.CARD_REQUIRED
    r = login(org["admin_email"], org["admin_password"]).get("/v1/logs")
    assert r.status_code == 402


def test_a_paid_workspace_with_no_subscription_and_no_grant_is_card_locked(make_org, login, gate_armed):
    """A one-time payment leaves a paid tier and no subscription id: the gate bites."""
    org = make_org(access="pro")
    assert _row(org["org_id"]).staff_grant is False
    r = login(org["admin_email"], org["admin_password"]).get("/v1/logs")
    assert r.status_code == 402
    assert r.json()["detail"]["code"] == "card_required"


def test_the_flag_is_what_exempts(make_org, gate_armed):
    org = make_org(access="pro")
    assert billing_state.card_lock(_row(org["org_id"])).reason == billing_state.CARD_REQUIRED
    _patch(org["org_id"], staff_grant=True)
    assert billing_state.card_lock(_row(org["org_id"])) is None


# ══ each grant, through its route ════════════════════════════════════════════

@pytest.mark.parametrize("plan", ["pro", "max", "premium", "free"])
def test_set_plan_opens_the_dashboard(make_org, login, make_staff, staff_login, gate_armed, plan):
    """Set plan: an invoice customer activated by hand (paid tiers), or a demo ("free")."""
    org = make_org()
    staff = _staff(make_staff, staff_login)
    r = staff.post(f"/admin/v1/organizations/{org['org_id']}/plan", json={"plan": plan})
    assert r.status_code == 200, r.text
    _opens(login, org["admin_email"], org["admin_password"])
    assert _row(org["org_id"]).staff_grant is True


def test_approve_demo_opens_the_dashboard(make_org, login, make_staff, staff_login, gate_armed):
    org = make_org()
    staff = _staff(make_staff, staff_login)
    assert staff.post(f"/admin/v1/organizations/{org['org_id']}/approve").status_code == 200
    _opens(login, org["admin_email"], org["admin_password"])
    assert _row(org["org_id"]).staff_grant is True


def test_extend_trial_on_a_locked_workspace_opens_the_dashboard(
        make_org, login, make_staff, staff_login, gate_armed):
    org = make_org()
    staff = _staff(make_staff, staff_login)
    r = staff.post(f"/admin/v1/organizations/{org['org_id']}/trial", json={"days": 14})
    assert r.status_code == 200 and r.json()["approved"] is True, r.text
    _opens(login, org["admin_email"], org["admin_password"])
    assert _row(org["org_id"]).staff_grant is True


def test_extending_a_paid_workspaces_trial_grants_nothing(
        make_org, login, make_staff, staff_login, gate_armed):
    """Not awaiting approval, so the route only moves a date, and on a paid tier no
    trial rule reads it: nothing was granted, so the card gate still answers."""
    org = make_org(access="pro")
    staff = _staff(make_staff, staff_login)
    r = staff.post(f"/admin/v1/organizations/{org['org_id']}/trial", json={"days": 14})
    assert r.status_code == 200 and r.json()["approved"] is False, r.text
    assert _row(org["org_id"]).staff_grant is False
    r = login(org["admin_email"], org["admin_password"]).get("/v1/logs")
    assert r.status_code == 402 and r.json()["detail"]["code"] == "card_required"


def test_a_purchase_replaces_the_grant(make_org, login, gate_armed):
    """A payment ends the grant: one with a subscription id is exempt by that id,
    and one without (a one-time charge) meets the gate as any other payer does."""
    from app.routers.billing import _upgrade_existing_org
    _campaign()
    org = make_org()
    c = login(org["admin_email"], org["admin_password"])
    assert c.post("/v1/billing/redeem", json={"code": CODE}).status_code == 200
    assert _row(org["org_id"]).staff_grant is True
    with SessionLocal() as db:
        _upgrade_existing_org(db, org["org_id"], "cus_one_time", "", "pro")   # no subscription id
        db.commit()
    assert _row(org["org_id"]).staff_grant is False
    r = c.get("/v1/logs")
    assert r.status_code == 402 and r.json()["detail"]["code"] == "card_required"


def test_signup_with_an_evaluation_offer_opens_the_dashboard(client, login, gate_armed):
    _campaign()
    email = "evaluator@card-gate.test"
    r = client.post("/v1/signup", json={"email": email, "offer_code": CODE})
    assert r.status_code == 200, r.text
    org_id = r.json()["org_id"]
    # Signup invites the admin by email; set a password here instead of reading the mail.
    with SessionLocal() as db:
        user = db.query(User).filter(User.org_id == uuid.UUID(org_id)).one()
        user.password_hash = bcrypt.hashpw(b"evaluatorpass1", bcrypt.gensalt()).decode()
        db.commit()
    _opens(login, email, "evaluatorpass1")
    assert _row(org_id).staff_grant is True


def test_a_plain_signup_is_not_a_grant(client, gate_armed):
    r = client.post("/v1/signup", json={"email": "plain@card-gate.test"})
    assert r.status_code == 200, r.text
    assert _row(r.json()["org_id"]).staff_grant is False


def test_redeeming_an_offer_opens_the_dashboard(make_org, login, gate_armed):
    _campaign()
    org = make_org()
    c = login(org["admin_email"], org["admin_password"])
    assert c.post("/v1/billing/redeem", json={"code": CODE}).status_code == 200
    assert c.get("/v1/logs").status_code == 200
    assert _row(org["org_id"]).staff_grant is True


def test_billing_access_asks_a_card_only_of_a_workspace_the_gate_would_lock(make_org, login, gate_armed):
    """Round 2: `card_required` said the deployment's switch, so a granted workspace was told a card is required
    while the gate exempted it. It now says whether this workspace is asked: never one the gate exempts."""
    granted = make_org(access="demo")                 # approve_demo: staff_grant
    gated = make_org(access="pro")                    # paid, no subscription, no grant
    a = login(granted["admin_email"], granted["admin_password"]).get("/v1/billing/access").json()
    assert a["card_required"] is False and a["locked"] is False, a
    g = login(gated["admin_email"], gated["admin_password"]).get("/v1/billing/access").json()
    assert g["card_required"] is True and g["reason"] == "card_required", g


def test_billing_access_asks_no_card_when_the_gate_is_off(make_org, login):
    gated = make_org(access="pro")
    d = login(gated["admin_email"], gated["admin_password"]).get("/v1/billing/access").json()
    assert d["card_required"] is False, d


# ══ #581 · the grant's end is its own step, and one helper writes the grant ═══

def test_end_trial_leaves_the_grant_and_end_grant_ends_it():
    """`end_trial` cleared `staff_grant` for every caller, Set plan included, which then granted again: an ordering
    dependency. A trial's end is not a grant's end; a payment ends the grant through `end_grant`."""
    from types import SimpleNamespace
    org = SimpleNamespace(trial_ends_at=None, approval_status="approved", staff_grant=True)
    billing_state.end_trial(org)
    assert org.staff_grant is True
    billing_state.end_grant(org)
    assert org.staff_grant is False


def test_every_purchase_path_ends_the_grant():
    """The three paths a processor's money arrives on (Paddle purchase, Paddle renewal, Stripe upgrade) end the grant,
    through `billing_state.on_processor_payment` since #586, which calls `end_grant`; Set plan on a paid tier does
    neither (it grants)."""
    import inspect
    from app import billing_state
    from app.routers import admin_orgs, billing
    for fn in (billing._paddle_apply_purchase, billing._paddle_renewal, billing._upgrade_existing_org):
        assert "billing_state.on_processor_payment(db, org," in inspect.getsource(fn), fn.__name__
    assert "end_grant(org)" in inspect.getsource(billing_state.on_processor_payment)
    src = inspect.getsource(admin_orgs.set_organization_plan)
    assert "end_grant" not in src and "on_processor_payment" not in src


def test_only_the_grant_helper_writes_the_grant():
    """Five hand-written `staff_grant = True` (approve_demo, Set plan, signup, redeem, seed_org): one helper,
    `billing_state.grant_by_staff`, now writes it, and `end_grant` is the only other writer."""
    import ast
    from pathlib import Path
    backend = Path(__file__).resolve().parents[2]
    writers = []
    for path in [*(backend / "app").rglob("*.py"), *(backend / "scripts").rglob("*.py")]:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for node in ast.walk(fn):
                hit = (isinstance(node, ast.Assign)
                       and any(isinstance(t, ast.Attribute) and t.attr == "staff_grant" for t in node.targets)) or (
                       isinstance(node, ast.keyword) and node.arg == "staff_grant")
                if hit:
                    writers.append(f"{path.relative_to(backend).as_posix()}::{fn.name}")
    assert sorted(set(writers)) == ["app/billing_state.py::end_grant", "app/billing_state.py::grant_by_staff"], \
        writers


@pytest.mark.parametrize("plan", ["free", "pro"])
def test_set_plan_grants_once(make_org, make_staff, staff_login, monkeypatch, plan):
    """Set plan "free" wrote the grant twice (in approve_demo, then by hand); a paid tier relied on end_trial
    clearing it first. Each now grants once, through the helper."""
    calls = []
    real = billing_state.grant_by_staff
    monkeypatch.setattr(billing_state, "grant_by_staff", lambda org: calls.append(org.id) or real(org))
    org = make_org(access="pro") if plan == "free" else make_org()
    staff = _staff(make_staff, staff_login)
    r = staff.post(f"/admin/v1/organizations/{org['org_id']}/plan", json={"plan": plan})
    assert r.status_code == 200, r.text
    assert len(calls) == 1, calls
    assert _row(org["org_id"]).staff_grant is True
