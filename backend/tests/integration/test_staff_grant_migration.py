"""#564 · migration 0091: `organizations.staff_grant`, and the backfill that reads what a grant wrote.

The flag is set by every grant from 0091 on (test_staff_grant_card_gate.py). A workspace granted before it holds the
flag only if the migration finds the grant in the row: an approval (`approval_status = 'approved'`), an evaluation
(`evaluation_offer_id`, or its `evaluation_redemptions` row after the offer ended), or a staff action that grants
(`org.plan.set`, `org.approve`). An `org.trial.extend` alone is not one: an extend that granted approved the workspace,
and one that moved an open workspace's date, or shortened it, granted nothing. Each is planted below on its own
workspace, beside workspaces that hold none, and the column is dropped and re-added by the real migration.
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import text

from app.admin_audit import record_admin_action
from app.db import SessionLocal, engine
from app.models import EvaluationRedemption, Organization, StaffUser

BACKEND = Path(__file__).resolve().parents[2]


def _alembic(*args):
    env = dict(os.environ)
    env.setdefault("DATABASE_URL", "postgresql+psycopg://foxy:foxy@localhost:5433/foxy_pytest_exa")
    return subprocess.run([sys.executable, "-m", "alembic", *args],
                          cwd=BACKEND, capture_output=True, text=True, env=env)


def _head() -> str:
    revisions, parents = set(), set()
    for path in (BACKEND / "migrations" / "versions").glob("*.py"):
        found = {}
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in ("revision", "down_revision"):
                        found[target.id] = node.value.value
        revisions.add(found["revision"])
        if found.get("down_revision"):
            parents.add(found["down_revision"])
    (head,) = revisions - parents
    return head


def _scalar(statement: str, **params):
    with engine.begin() as conn:
        return conn.execute(text(statement), params).scalar_one_or_none()


@pytest.fixture
def at_the_tip():
    assert _scalar("SELECT version_num FROM alembic_version") == _head(), "the lane database is not at the tip"
    yield
    if _scalar("SELECT version_num FROM alembic_version") != _head():
        _alembic("upgrade", "head")


def test_0091_revises_0090():
    # 0091 was the head until 0092 (#549); test_terms_acceptance.py pins the head now.
    src = next((BACKEND / "migrations" / "versions").glob("0091_*.py")).read_text(encoding="utf-8")
    assert 'down_revision = "0090"' in src
    assert "from app" not in src and "import app" not in src, "a migration imports nothing from app.*"


def _org(db, name: str, **fields) -> uuid.UUID:
    org = Organization(id=uuid.uuid4(), name=name, api_key_hash=uuid.uuid4().hex, **fields)
    db.add(org)
    db.flush()
    return org.id


def test_the_backfill_marks_each_grant_and_nothing_else(make_staff, at_the_tip):
    staff_id = uuid.UUID(make_staff()["id"])
    now = datetime.now(timezone.utc)
    with SessionLocal() as db:
        staff = db.get(StaffUser, staff_id)
        expect = {
            _org(db, "approved demo", approval_status="approved"): True,
            _org(db, "live evaluation", plan_tier="premium", evaluation_offer_id="offer-a",
                 evaluation_credit_limit=10, evaluation_ends_at=now + timedelta(days=3)): True,
            _org(db, "ended evaluation", plan_tier="pro", stripe_subscription_id="sub_paid"): True,
            _org(db, "set plan", plan_tier="pro", subscription_status="active"): True,
            _org(db, "approve", plan_tier="free"): True,
            _org(db, "approving extend", plan_tier="free", approval_status="approved"): True,
            _org(db, "shortened paid trial", plan_tier="pro", subscription_status="active"): False,
            _org(db, "plain", plan_tier="free"): False,
            _org(db, "pending demo", plan_tier="free", approval_status="pending"): False,
            _org(db, "subscriber", plan_tier="pro", paddle_subscription_id="sub_paddle"): False,
            _org(db, "suspended", plan_tier="free"): False,
        }
        ids = {db.get(Organization, i).name: i for i in expect}
        db.add(EvaluationRedemption(offer_id="offer-b", org_id=ids["ended evaluation"], email_hash="0" * 64,
                                    credits_granted=10, expires_at=now - timedelta(days=1)))
        for name, action in (("set plan", "org.plan.set"), ("approve", "org.approve"),
                             ("approving extend", "org.trial.extend"), ("shortened paid trial", "org.trial.extend"),
                             ("suspended", "org.suspend")):
            record_admin_action(db, staff, action, target_org_id=ids[name], target_type="organization",
                                target_id=str(ids[name]))
        db.commit()

    down = _alembic("downgrade", "0090")
    assert down.returncode == 0, down.stderr[-800:]
    assert _scalar("SELECT count(*) FROM information_schema.columns "
                   "WHERE table_name = 'organizations' AND column_name = 'staff_grant'") == 0
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-800:]

    got = {i: _scalar("SELECT staff_grant FROM organizations WHERE id = :i", i=i) for i in expect}
    names = {i: n for n, i in ids.items()}
    assert {names[i]: v for i, v in got.items()} == {names[i]: v for i, v in expect.items()}


def test_a_new_row_that_names_nothing_defaults_to_false():
    """Production's code from before 0091 never names the column; its INSERTs must still land, as no grant."""
    org_id = uuid.uuid4()
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO organizations (id, name, api_key_hash) VALUES (:i, 'old image', :h)"),
                     {"i": org_id, "h": uuid.uuid4().hex})
    assert _scalar("SELECT staff_grant FROM organizations WHERE id = :i", i=org_id) is False


def test_0092_clears_the_grant_where_a_purchase_followed_it(make_staff, at_the_tip):
    """0091's backfill set the flag on every workspace that was ever granted; at runtime a purchase clears it
    (`billing_state.end_trial`). 0092 brings the old rows into line. A purchase is a PAID invoice from a processor
    (`provider` stripe or paddle), what Stripe's invoice webhook and Paddle's receipt write; Set plan's own receipt is
    `manual` and is the grant, not a purchase. It followed the grant when it is later than the workspace's last
    grant record: an `org.plan.set` or `org.approve` action, an `org.trial.extend` that approved, or its evaluation
    redemption. A workspace whose only grant mark is `approval_status` (seed_org) has no dated grant, so any such
    payment follows it."""
    from app.models import Invoice

    staff_id = uuid.UUID(make_staff()["id"])
    now = datetime.now(timezone.utc)
    later, earlier = now + timedelta(hours=1), now - timedelta(days=1)
    with SessionLocal() as db:
        staff = db.get(StaffUser, staff_id)
        names = {}

        def org(name, *, approved=False, actions=(), redeemed=None, invoices=()):
            oid = _org(db, name, plan_tier="pro", approval_status="approved" if approved else None)
            names[oid] = name
            for action, detail in actions:
                record_admin_action(db, staff, action, target_org_id=oid, target_type="organization",
                                    target_id=str(oid), detail=detail)
            if redeemed is not None:
                db.add(EvaluationRedemption(offer_id=f"offer-{name}", org_id=oid, email_hash=uuid.uuid4().hex * 2,
                                            credits_granted=10, expires_at=now, created_at=redeemed))
            for provider, status, at in invoices:
                db.add(Invoice(org_id=oid, provider=provider, provider_ref=uuid.uuid4().hex, status=status,
                               created_at=at))
            return oid

        expect = {
            org("demo then paid", approved=True, actions=[("org.approve", None)],
                invoices=[("paddle", "paid", later)]): False,
            org("evaluation then paid", redeemed=earlier - timedelta(days=1),
                invoices=[("paddle", "paid", earlier)]): False,
            org("seeded then paid", approved=True, invoices=[("stripe", "paid", earlier)]): False,
            org("paid then shortened", approved=True, actions=[("org.trial.extend", {"days": -3})],
                invoices=[("paddle", "paid", earlier)]): False,
            org("paid then set plan", actions=[("org.plan.set", {"plan": "pro"})],
                invoices=[("paddle", "paid", earlier)]): True,
            org("paid then approving extend", approved=True,
                actions=[("org.trial.extend", {"days": 7, "approved": True})],
                invoices=[("paddle", "paid", earlier)]): True,
            org("set plan with its receipt", actions=[("org.plan.set", {"plan": "pro"})],
                invoices=[("manual", "paid", later)]): True,
            org("unpaid invoice", approved=True, invoices=[("stripe", "open", later)]): True,
        }
        db.commit()

    down = _alembic("downgrade", "0090")
    assert down.returncode == 0, down.stderr[-800:]
    up = _alembic("upgrade", "head")
    assert up.returncode == 0, up.stderr[-800:]
    got = {names[i]: _scalar("SELECT staff_grant FROM organizations WHERE id = :i", i=i) for i in expect}
    assert got == {names[i]: v for i, v in expect.items()}
