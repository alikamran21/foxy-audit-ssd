"""pre-paddle P2: no dashboard without payment or a staff grant (the owner, 2026-10-14).

foxy-extras plans/pre-paddle-fixes.md, batch B. One test per path the plan names,
each through the real routes:

  * a new email account and a new Google account are created locked;
  * an existing free workspace is locked too (no migration: `billing_state.
    awaiting_approval` reads `!= "approved"`), and still reaches its own evidence;
  * a paid workspace, a live evaluation and a staff grant are never locked by it;
  * a staff-approved demo runs 7 days, then the trial lock (not this one) closes it;
  * a staff plan set and a purchase (a stubbed, signed Paddle webhook) lift it;
  * company SSO creates no workspace, and its member meets the same lock;
  * Book a demo files the request staff see;
  * the SDK of a locked workspace keeps its events in the spool and delivers them,
    unchanged, once the workspace opens (the shipped dispatcher, not a copy).

Assertions say what they WANT (`== 200`, `== 402` with its code), never `!= 402`:
a 405 from a route that does not exist satisfies the second.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import pathlib
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlparse

import threading

import bcrypt
import pytest
from sqlalchemy import func, select, text

from app import billing_state, oidc, paddle, urlsafety
from app.config import get_settings
from app.db import SessionLocal, engine
from app.models import AdminAction, AuditLog, MarketingLead, Organization, User

PADDLE_SECRET = "pdl_ntfset_test_secret_ppb"
PRICE_PRO = "pri_test_pro_ppb"
PRICE_MAX = "pri_test_max_ppb"


# ── helpers ──────────────────────────────────────────────────────────────────

def _set(org_id, **fields) -> None:
    with SessionLocal() as db:
        o = db.get(Organization, uuid.UUID(str(org_id)))
        for k, v in fields.items():
            setattr(o, k, v)
        db.commit()


def _org(org_id) -> Organization:
    with SessionLocal() as db:
        o = db.get(Organization, uuid.UUID(str(org_id)))
        db.expunge(o)
        return o


def _org_count() -> int:
    with SessionLocal() as db:
        return int(db.execute(select(func.count()).select_from(Organization)).scalar_one())


def _ledger_rows(org_id) -> int:
    with SessionLocal() as db:
        return int(db.execute(select(func.count()).select_from(AuditLog)
                              .where(AuditLog.org_id == uuid.UUID(str(org_id)))).scalar_one())


def _days(n: float) -> datetime:
    return datetime.now(timezone.utc) + timedelta(days=n)


def _event() -> dict:
    h = hashlib.sha256(str(uuid.uuid4()).encode()).hexdigest()
    return {"prompt_hash": h, "response_hash": h, "token_count": 8, "policy_tag": "ppb"}


def _ingest(client, org):
    """`POST /v1/logs/batch`, the SDK's route, with the workspace's own key."""
    return client.post("/v1/logs/batch", headers=org["auth"], json=[_event()])


def _locked_by_this_rule(response) -> None:
    assert response.status_code == 402, response.text
    assert response.json()["detail"]["code"] == billing_state.ACCOUNT_PENDING, response.text


def _staff(make_staff, staff_login, role="superadmin", **kw):
    who = make_staff(role=role)
    return staff_login(who["email"], who["password"], **kw)


def _set_password(email: str, password: str = "ppbpass12345") -> str:
    """Stand in for the emailed set-password link: signup and Google store a
    random placeholder hash nobody knows."""
    with SessionLocal() as db:
        u = db.execute(select(User).where(User.email == email)).scalars().one()
        u.password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()
        db.commit()
    return password


def _staff_actions(org_id, action: str) -> list[AdminAction]:
    with SessionLocal() as db:
        rows = db.execute(select(AdminAction).where(
            AdminAction.target_org_id == uuid.UUID(str(org_id)),
            AdminAction.action == action)).scalars().all()
        for r in rows:
            db.expunge(r)
        return list(rows)


# ── 1 · new accounts are created locked ──────────────────────────────────────

def test_a_new_email_account_is_created_locked(client, login):
    r = client.post("/v1/signup", json={"email": "ppb-new@test.dev", "name": "New Co"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["locked"] is True
    assert "choose a plan" in body["message"].lower() and "request a demo" in body["message"].lower()

    row = _org(body["org_id"])
    assert row.plan_tier == "free" and row.approval_status is None
    assert row.trial_ends_at is None, "a 7-day clock started before anybody approved a demo"

    c = login("ppb-new@test.dev", _set_password("ppb-new@test.dev"))
    refused = c.get("/v1/logs")
    _locked_by_this_rule(refused)
    assert refused.json()["detail"]["message"].startswith("Choose a plan to open your workspace.")
    access = c.get("/v1/billing/access").json()
    assert access["locked"] is True and access["reason"] == billing_state.ACCOUNT_PENDING
    assert access["capture_blocked"] is True and access["demo_requested"] is False
    # It can sign in, buy and sign out: the remedy stays reachable.
    assert c.get("/v1/auth/me").status_code == 200
    assert c.get("/v1/billing/plans").status_code == 200
    assert c.post("/v1/auth/logout").status_code == 200

    # The key it was shown once is refused too, before anything is written.
    org = {"auth": {"Authorization": f"Bearer {body['api_key']}"}}
    _locked_by_this_rule(_ingest(client, org))
    assert _ledger_rows(body["org_id"]) == 0


def test_a_new_google_account_is_created_locked(client, monkeypatch):
    from app.routers import auth_google

    monkeypatch.setattr(get_settings(), "google_oauth_client_id", "test-client-id")
    monkeypatch.setattr(auth_google, "_verify_google_token", lambda credential, client_id: {
        "email": "ppb-google@test.dev", "sub": "g-ppb-1", "email_verified": True,
        "name": "Google Co"})
    r = client.post("/v1/auth/google", json={"credential": "x", "terms_accepted": True})
    assert r.status_code == 200, r.text

    with SessionLocal() as db:
        row = db.execute(select(Organization).where(
            Organization.contact_email == "ppb-google@test.dev")).scalars().one()
        assert row.plan_tier == "free" and row.approval_status is None
        assert row.trial_ends_at is None, "the Google door started a clock the email door does not"
    _locked_by_this_rule(client.get("/v1/logs"))
    assert client.get("/v1/billing/access").json()["locked"] is True


# ── 2 · existing free workspaces are locked too, and keep their evidence ─────

@pytest.mark.parametrize("fields", [
    {"plan_tier": None, "trial_ends_at": None},                 # seeded, never billed
    {"plan_tier": "free", "trial_ends_at": _days(-300)},        # signed up long ago
    {"plan_tier": "free", "trial_ends_at": _days(5)},           # signed up yesterday
], ids=["no-tier", "old-trial", "live-trial"])
def test_an_existing_free_workspace_is_locked_too(client, make_org, login, fields):
    """Every row from before P2 holds NULL. None of them is grandfathered now,
    whatever its trial stamp says; the lock is the same one a new account gets."""
    org = make_org(approval_status=None)
    _set(org["org_id"], **fields)

    c = login(org["admin_email"], org["admin_password"])
    _locked_by_this_rule(c.get("/v1/logs"))
    _locked_by_this_rule(c.get("/v1/usage"))
    _locked_by_this_rule(_ingest(client, org))
    assert billing_state.trial_lock(_org(org["org_id"])) is None, (
        "the trial lock fired on a workspace nobody approved: its sentence would say a "
        "demo ended that never began")
    # A lock withholds the service, never the evidence already recorded.
    assert c.get("/v1/logs/export").status_code == 200
    assert c.get("/v1/verify").status_code == 200
    assert c.get("/v1/coverage").status_code == 200


# ── 3 · never locked by it: paid, a live evaluation, a staff grant ───────────

@pytest.mark.parametrize("tier,status", [
    ("pro", "active"), ("max", "active"), ("premium", "active"),
    ("pro", "past_due"), ("pro", "cancelled"),
])
def test_a_paid_workspace_is_never_locked_by_it(client, make_org, login, tier, status):
    """approval_status NULL, the value every buyer's row holds: money outranks it.
    `past_due` inside its grace window and `cancelled` keep the dashboard, as they
    always have; neither is told to choose a plan."""
    org = make_org(approval_status=None)
    _set(org["org_id"], plan_tier=tier, subscription_status=status,
         past_due_since=(datetime.now(timezone.utc) if status == "past_due" else None))
    row = _org(org["org_id"])
    assert billing_state.awaiting_approval(row) is False
    assert billing_state.pending_lock(row) is None
    c = login(org["admin_email"], org["admin_password"])
    assert c.get("/v1/logs").status_code == 200
    if status != "cancelled":
        assert _ingest(client, org).status_code == 202


def test_a_live_evaluation_is_never_locked_by_it(client, make_org, login):
    org = make_org(approval_status=None)
    _set(org["org_id"], plan_tier="premium", evaluation_offer_id="ppb-offer",
         evaluation_credit_limit=50, evaluation_credits_used=0,
         evaluation_ends_at=_days(10), monthly_log_quota=None)
    c = login(org["admin_email"], org["admin_password"])
    assert c.get("/v1/logs").status_code == 200
    assert _ingest(client, org).status_code == 202

    # Even a tier edited back to free by hand cannot put a live offer in the queue.
    _set(org["org_id"], plan_tier="free")
    assert billing_state.awaiting_approval(_org(org["org_id"])) is False

    # A lapsed one is the evaluation lock's, with its own words, never this one's.
    _set(org["org_id"], plan_tier="premium", evaluation_ends_at=_days(-1))
    r = c.get("/v1/logs")
    assert r.status_code == 402 and r.json()["detail"]["code"] == billing_state.EVALUATION_EXPIRED


def test_a_staff_grant_is_never_locked_by_it(make_org, login):
    org = make_org(approval_status=None)
    _set(org["org_id"], plan_tier="free", approval_status="approved", trial_ends_at=_days(3))
    assert billing_state.awaiting_approval(_org(org["org_id"])) is False
    c = login(org["admin_email"], org["admin_password"])
    assert c.get("/v1/logs").status_code == 200


# ── 4 · staff grant access by hand ───────────────────────────────────────────

def test_a_staff_approved_demo_runs_seven_days_then_the_trial_lock_closes_it(
        client, make_org, login, make_staff, staff_login):
    org = make_org(approval_status=None)
    _set(org["org_id"], plan_tier="free")
    c = login(org["admin_email"], org["admin_password"])
    _locked_by_this_rule(c.get("/v1/logs"))

    # Step-up gated like its neighbours: no grant, no approval.
    bare = _staff(make_staff, staff_login, role="operator", with_step_up=False)
    r = bare.post(f"/admin/v1/organizations/{org['org_id']}/approve")
    assert r.status_code == 403 and r.json()["detail"] == "step_up_required"
    assert _org(org["org_id"]).approval_status is None

    approved_at = datetime.now(timezone.utc)
    r = _staff(make_staff, staff_login, role="operator").post(
        f"/admin/v1/organizations/{org['org_id']}/approve")
    assert r.status_code == 200, r.text
    [action] = _staff_actions(org["org_id"], "org.approve")
    assert action.chain_hash, "the approval is not in the staff chain"

    assert c.get("/v1/logs").status_code == 200
    assert _ingest(client, org).status_code == 202

    row = _org(org["org_id"])
    assert row.approval_status == "approved"
    day = timedelta(days=1)
    assert billing_state.dashboard_lock(row, approved_at + 6 * day) is None
    assert billing_state.dashboard_lock(row, approved_at + 7 * day - timedelta(minutes=1)) is None
    ended = billing_state.dashboard_lock(row, approved_at + 7 * day + timedelta(seconds=5))
    assert ended is not None and ended.reason == billing_state.TRIAL_EXPIRED, (
        "day 7 did not close the demo, or closed it with the wrong sentence")

    _set(org["org_id"], trial_ends_at=_days(-0.001))
    r = c.get("/v1/logs")
    assert r.status_code == 402 and r.json()["detail"]["code"] == billing_state.TRIAL_EXPIRED
    # A second approval is refused: extend_trial is the tool for more days.
    assert _staff(make_staff, staff_login).post(
        f"/admin/v1/organizations/{org['org_id']}/approve").status_code == 409


def test_a_staff_plan_set_opens_a_locked_workspace(client, make_org, login, make_staff,
                                                   staff_login):
    org = make_org(approval_status=None)
    c = login(org["admin_email"], org["admin_password"])
    _locked_by_this_rule(c.get("/v1/logs"))

    bare = _staff(make_staff, staff_login, with_step_up=False)
    r = bare.post(f"/admin/v1/organizations/{org['org_id']}/plan", json={"plan": "pro"})
    assert r.status_code == 403 and r.json()["detail"] == "step_up_required"

    staff = _staff(make_staff, staff_login)
    # "free" grants (rework 1, candidate 7): a 7-day demo, approved through the same
    # helper as Approve demo and recorded on the action. It used to stamp a trial
    # the rule ignored while the console showed "trial ends ...".
    before = datetime.now(timezone.utc)
    assert staff.post(f"/admin/v1/organizations/{org['org_id']}/plan",
                      json={"plan": "free"}).status_code == 200
    assert c.get("/v1/logs").status_code == 200
    row = _org(org["org_id"])
    assert row.approval_status == "approved"
    days = timedelta(days=get_settings().trial_days)
    assert before + days <= row.trial_ends_at <= datetime.now(timezone.utc) + days
    [free_set] = _staff_actions(org["org_id"], "org.plan.set")
    assert free_set.detail["approved"] is True, free_set.detail

    _set(org["org_id"], approval_status=None, trial_ends_at=None)     # locked again
    _locked_by_this_rule(c.get("/v1/logs"))
    r = staff.post(f"/admin/v1/organizations/{org['org_id']}/plan",
                   json={"plan": "pro", "payment_reference": "INV-PPB-1"})
    assert r.status_code == 200, r.text
    assert len(_staff_actions(org["org_id"], "org.plan.set")) == 2
    assert c.get("/v1/logs").status_code == 200
    assert _ingest(client, org).status_code == 202
    assert c.get("/v1/billing/access").json()["reason"] == billing_state.NONE


def test_approve_takes_any_locked_free_workspace_and_refuses_the_rest(
        make_org, make_staff, staff_login):
    staff = _staff(make_staff, staff_login)
    never_asked = make_org(approval_status=None)
    asked = make_org(approval_status="pending")
    paid = make_org(approval_status=None)
    _set(paid["org_id"], plan_tier="pro", subscription_status="active")
    for org in (never_asked, asked):
        r = staff.post(f"/admin/v1/organizations/{org['org_id']}/approve")
        assert r.status_code == 200, r.text
        assert _org(org["org_id"]).approval_status == "approved"
    r = staff.post(f"/admin/v1/organizations/{paid['org_id']}/approve")
    assert r.status_code == 409, "a paying customer was put on a 7-day clock"
    assert _org(paid["org_id"]).trial_ends_at is None


def test_the_console_sees_every_locked_workspace(make_org, make_staff, staff_login):
    """The queue is the server's rule, read off each row, not a second copy of it."""
    rows = {
        "never_asked": make_org(approval_status=None),
        "asked": make_org(approval_status="pending"),
        "open_demo": make_org(approval_status="approved"),
        "ended_demo": make_org(approval_status="approved"),
        "paid": make_org(approval_status=None),
    }
    _set(rows["open_demo"]["org_id"], plan_tier="free", trial_ends_at=_days(3))
    _set(rows["ended_demo"]["org_id"], plan_tier="free", trial_ends_at=_days(-1))
    _set(rows["paid"]["org_id"], plan_tier="max", subscription_status="active")
    staff = _staff(make_staff, staff_login, role="viewer")
    listed = {o["id"]: o for o in staff.get("/admin/v1/organizations").json()}
    want = {"never_asked": "account_pending", "asked": "account_pending",
            "open_demo": None, "ended_demo": "trial_expired", "paid": None}
    for name, org in rows.items():
        assert listed[org["org_id"]]["access_lock"] == want[name], name
        overview = staff.get(f"/admin/v1/organizations/{org['org_id']}/overview").json()
        assert overview["access_lock"] == want[name], name
    assert listed[rows["asked"]["org_id"]]["approval_status"] == "pending"
    assert listed[rows["never_asked"]["org_id"]]["approval_status"] is None


def test_a_locked_workspace_is_never_told_its_trial_ends(make_org, monkeypatch):
    """The hourly sweep emails "your trial ends on ..." to any live workspace whose
    stamp is due. A locked one (a free workspace from before P2 that still carries
    its signup stamp, or one staff set to "free" without approving) has no trial
    running, so it is skipped; an approved demo on the same day still hears."""
    from app import user_notifications as un
    sent = []
    monkeypatch.setattr(un.email_mod, "send_email", lambda **kw: (sent.append(kw["to"]), True)[1])
    due = datetime.now(timezone.utc) + timedelta(days=get_settings().billing_change_notice_days)
    locked = make_org(approval_status=None)
    demo = make_org(approval_status="approved")
    for org in (locked, demo):
        _set(org["org_id"], plan_tier="free", trial_ends_at=due, contact_email=org["admin_email"])
    with SessionLocal() as db:
        assert un.send_trial_ending_notices(db) == 1
    assert sent == [demo["admin_email"]], sent


# ── 5 · a purchase lifts the lock (a signed, stubbed Paddle webhook) ─────────

def _paddle_sign(body: bytes) -> str:
    ts = int(time.time())
    mac = hmac.new(PADDLE_SECRET.encode(), f"{ts}:".encode() + body, hashlib.sha256).hexdigest()
    return f"ts={ts};h1={mac}"


def test_a_purchase_lifts_the_lock_end_to_end(client, make_org, login, monkeypatch):
    org = make_org(approval_status=None)
    c = login(org["admin_email"], org["admin_password"])
    _locked_by_this_rule(c.get("/v1/logs"))
    _locked_by_this_rule(_ingest(client, org))

    s = get_settings()
    for k, v in (("paddle_api_key", "sdbx_test_key"), ("paddle_webhook_secret", PADDLE_SECRET),
                 ("paddle_price_pro", PRICE_PRO), ("paddle_price_max", PRICE_MAX),
                 ("paddle_env", "live")):   # L49 · live ignores the sandbox allowlist
        monkeypatch.setattr(s, k, v)
    captured: dict = {}

    def _fake(method, path, body=None):
        captured.update({"method": method, "path": path, "body": body})
        return {"data": {"id": "txn_ppb", "checkout": {"url": "https://pay.paddle.test/?_ptxn=txn_ppb"}}}
    monkeypatch.setattr(paddle, "_request", _fake)

    # The plan page's buy button: the upgrade route answers from inside the lock.
    r = c.post("/v1/billing/upgrade-session", json={"plan": "pro"})
    assert r.status_code == 200, r.text
    assert captured["body"]["custom_data"]["foxy_org_id"] == org["org_id"]

    body = json.dumps({
        "event_id": f"evt_{uuid.uuid4().hex[:24]}", "event_type": "transaction.completed",
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "notification_id": f"ntf_{uuid.uuid4().hex[:24]}",
        "data": {"id": "txn_ppb", "status": "completed", "customer_id": "ctm_ppb",
                 "subscription_id": "sub_ppb",
                 "custom_data": {"foxy_org_id": org["org_id"], "foxy_plan": "pro"},
                 "items": [{"price": {"id": PRICE_PRO}, "quantity": 1}]},
    }).encode()
    before = _org_count()
    r = client.post("/v1/webhooks/paddle", content=body,
                    headers={"paddle-signature": _paddle_sign(body),
                             "content-type": "application/json"})
    assert r.status_code == 200 and r.json()["status"] == "upgraded", r.text
    assert _org_count() == before, "the purchase forked a second workspace"

    assert _org(org["org_id"]).plan_tier == "pro"
    assert c.get("/v1/logs").status_code == 200, "the lock did not lift on payment"
    assert _ingest(client, org).status_code == 202
    assert c.get("/v1/billing/access").json()["locked"] is False


# ── 6 · company SSO creates no workspace, and its member meets the same lock ──

def test_an_sso_member_of_a_locked_workspace_meets_the_same_lock(
        client, make_org, login, monkeypatch):
    monkeypatch.setattr(urlsafety, "_resolve", lambda host: ["93.184.216.34"])
    org = make_org()
    admin = login(org["admin_email"], org["admin_password"])
    assert admin.put("/v1/auth/sso/connection", json={
        "email_domain": "ppb-sso.com", "issuer": "https://idp.ppb-sso.com",
        "client_id": "cid-ppb", "client_secret": "shh-ppb", "active": True}).status_code == 200
    _set(org["org_id"], approval_status=None)          # an existing free workspace

    monkeypatch.setattr(oidc, "discover", lambda issuer: {
        "authorization_endpoint": "https://idp.ppb-sso.com/authorize",
        "token_endpoint": "https://idp.ppb-sso.com/token"})
    d = client.post("/v1/auth/sso/discover", json={"email": "bo@ppb-sso.com"}).json()
    state = parse_qs(urlparse(d["authorize_url"]).query)["state"][0]
    monkeypatch.setattr(oidc, "exchange_code", lambda **kw: {"id_token": "fake"})
    monkeypatch.setattr(oidc, "decode_id_token", lambda t: {"email": "bo@ppb-sso.com", "email_verified": True})
    monkeypatch.setattr(oidc, "valid_claims", lambda *a, **k: True)

    before = _org_count()
    r = client.get(f"/v1/auth/sso/callback?code=abc&state={state}", follow_redirects=False)
    assert r.status_code == 303, r.text
    assert _org_count() == before, "SSO created a workspace"
    with SessionLocal() as db:
        u = db.execute(select(User).where(User.email == "bo@ppb-sso.com")).scalars().one()
        assert str(u.org_id) == org["org_id"] and u.role == "member"

    _locked_by_this_rule(client.get("/v1/logs"))
    access = client.get("/v1/billing/access").json()
    assert access["locked"] is True and access["reason"] == billing_state.ACCOUNT_PENDING


# ── 7 · Book a demo files the request staff see ──────────────────────────────

def test_book_a_demo_files_the_request_staff_see(make_org, add_user, login):
    org = make_org(approval_status=None)
    add_user(org["org_id"], "ppb-member@test.dev", "memberpass123")
    member = login("ppb-member@test.dev", "memberpass123")

    r = member.post("/v1/billing/demo-request")
    assert r.status_code == 200, r.text
    assert {k: v for k, v in r.json().items() if k != "message"} == {"demo_requested": True, "created": True}
    assert _org(org["org_id"]).approval_status == "pending"

    access = member.get("/v1/billing/access").json()
    assert access["locked"] is True and access["demo_requested"] is True
    assert access["message"].startswith("Your demo request is with our team.")
    # L36 (F1): the 200 says the lock's sentence, so the page can draw it before its re-read answers
    assert r.json()["message"] == access["message"], (r.json(), access["message"])
    assert "email" not in access["message"].lower(), "it promises an email nothing sends"

    with SessionLocal() as db:
        [lead] = db.execute(select(MarketingLead).where(
            MarketingLead.email == "ppb-member@test.dev")).scalars().all()
        assert lead.source == "demo"
        assert org["org_id"] in lead.message, "staff cannot find the workspace from the request"

    again = member.post("/v1/billing/demo-request")
    assert again.status_code == 200 and again.json()["created"] is False
    with SessionLocal() as db:
        assert db.execute(select(func.count()).select_from(MarketingLead)).scalar_one() == 1


def test_book_a_demo_is_refused_where_there_is_nothing_to_approve(make_org, login):
    org = make_org(access="demo")                      # a staff grant already
    c = login(org["admin_email"], org["admin_password"])
    r = c.post("/v1/billing/demo-request")
    assert r.status_code == 409 and r.json()["detail"]["code"] == "not_awaiting_approval"
    assert r.json()["detail"]["reason"] == billing_state.NONE
    assert _org(org["org_id"]).approval_status == "approved"


# ── 8 · the plan page's catalog, with Paddle not set up ──────────────────────

def test_the_plan_page_shows_pro_and_max_with_their_list_prices(make_org, login, monkeypatch):
    s = get_settings()
    for k in ("paddle_api_key", "paddle_price_pro", "paddle_price_max", "stripe_secret_key",
              "stripe_price_pro", "stripe_price_max"):
        monkeypatch.setattr(s, k, "")
    org = make_org(approval_status=None)
    c = login(org["admin_email"], org["admin_password"])
    d = c.get("/v1/billing/plans").json()
    assert d["plans"] == [], "a tier was offered that checkout cannot complete"
    assert d["checkout_open"] is False
    by_tier = {p["tier"]: p for p in d["catalog"]}
    assert set(by_tier) == {"pro", "max"}
    assert by_tier["pro"]["price_usd_month"] == 49 and by_tier["max"]["price_usd_month"] == 199
    assert by_tier["pro"]["monthly_log_quota"] == s.quota_for("pro")
    assert by_tier["max"]["seat_limit"] == s.seat_limit_for("max")
    assert not any(p["sellable"] for p in d["catalog"])
    # What the buy button meets today, which the page answers with "payments open soon".
    r = c.post("/v1/billing/upgrade-session", json={"plan": "pro"})
    assert r.status_code == 503 and r.json()["detail"] == "billing not configured"


# ── 9 · the SDK of a locked workspace: kept, then delivered ──────────────────

def _sdk():
    sdk_src = pathlib.Path(__file__).resolve().parents[3] / "sdk" / "src"
    if str(sdk_src) not in sys.path:
        sys.path.insert(0, str(sdk_src))
    from foxy_audit import dispatch
    from foxy_audit.spool import EventSpool
    return dispatch, EventSpool


def test_a_locked_workspaces_sdk_keeps_its_events_and_delivers_them_once_opened(
        tmp_path, client, make_org, make_staff, staff_login):
    """The shipped dispatcher and spool, with `_post` redirected to this app: the
    one seam between the two halves (test_system_id.py's harness). A 402 is not a
    delivery: `raise_for_status` sends the batch to `spool.retry`, rows kept, the
    refusal as `last_error`. Nothing is dropped, and once staff open the workspace
    the same events land, under their own ids, on the next pass."""
    dispatch, EventSpool = _sdk()
    org = make_org(approval_status=None)
    path = str(tmp_path / "spool.sqlite3")
    endpoint = "https://backend.test/v1/logs/batch"
    spool = EventSpool(path)
    sent = []
    for seq in (1, 2, 3):
        spool.enqueue(endpoint, org["api_key"],
                      dict(_event(), event_id=str(uuid.uuid4()), client_id="c" * 32, client_seq=seq))
    with spool._connection() as conn:
        ids = sorted(r[0] for r in conn.execute("SELECT event_id FROM spool_events"))

    def _post(_endpoint, _api_key, body):
        sent.append([e["event_id"] for e in body])
        return client.post("/v1/logs/batch", headers=org["auth"], json=body)

    dispatcher = dispatch.AsyncDispatcher()            # a private one: no background thread
    dispatcher._post = _post
    dispatcher._paths = {path}

    dispatcher._flush_spool({path})
    with spool._connection() as conn:
        kept = conn.execute("SELECT count(*), max(last_error) FROM spool_events").fetchone()
    assert kept[0] == 3, "a 402 cost the customer events"
    assert "402" in (kept[1] or ""), kept
    assert _ledger_rows(org["org_id"]) == 0

    assert _staff(make_staff, staff_login).post(
        f"/admin/v1/organizations/{org['org_id']}/approve").status_code == 200
    with spool._connection() as conn:
        conn.execute("UPDATE spool_events SET next_attempt_at = 0")
    dispatcher._flush_spool({path})
    with spool._connection() as conn:
        assert conn.execute("SELECT count(*) FROM spool_events").fetchone()[0] == 0
    assert _ledger_rows(org["org_id"]) == 3
    assert sorted(sent[-1]) == ids, "the delivered events are not the ones that were kept"


# ── 10 · rework 1 (MAIN's gate on 620b2126, 2026-10-15) ──────────────────────

def _is_blocked_by(holder_pid: int) -> bool:
    """Is any backend waiting on `holder_pid`'s locks? `pg_blocking_pids`, never a
    count of waiters: test_human_review_queue.py's lesson, where an unrelated
    waiter released the poll early and the test passed with the lock removed."""
    with engine.begin() as conn:
        return bool(conn.execute(text(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity "
            "                WHERE :holder = ANY(pg_blocking_pids(pid)))"),
            {"holder": holder_pid}).scalar_one())


def _press_while_held(member, org_id, change_sql: str):
    """Press Book a demo while another transaction holds the workspace row."""
    return _while_held(org_id, lambda: member.post("/v1/billing/demo-request"), change_sql)


def _while_held(org_id, call, change_sql: str):
    """Make a request while another transaction holds the workspace row, change
    the row there and commit, then let the request finish. The overlap is forced:
    the request must be WAITING on the holder before the change is made, or the
    test proves nothing. The holder takes FOR NO KEY UPDATE, the request's own
    lock, so a foreign-key check (KEY SHARE) is never what it waits on."""
    holder = engine.connect()
    held = holder.begin()
    pid = holder.execute(text("SELECT pg_backend_pid()")).scalar_one()
    holder.execute(text("SELECT id FROM organizations WHERE id = :o FOR NO KEY UPDATE"),
                   {"o": org_id})
    out: dict = {}
    press = threading.Thread(target=lambda: out.__setitem__("r", call()))
    press.start()
    try:
        deadline = time.monotonic() + 30
        while not _is_blocked_by(pid):
            assert time.monotonic() < deadline, (
                "the press never waited on the held row: without the overlap this proves nothing")
            time.sleep(0.05)
        holder.execute(text(change_sql), {"o": org_id})
        held.commit()
    finally:
        holder.close()
        press.join(timeout=30)
        assert not press.is_alive(), "the press never returned"
    return out["r"]


def _leads() -> int:
    with SessionLocal() as db:
        return int(db.execute(select(func.count()).select_from(MarketingLead)).scalar_one())


def _keep_the_workspace_loaded(monkeypatch):
    """Hold the Organization `require_user` loads for the whole request, as a
    `request.state` stash or a loaded relationship would. The session's identity
    map keeps a clean object only weakly, so today nothing holds it and the locking
    SELECT builds a fresh one; the race is real the moment anything does, and this
    is the state the fix has to survive."""
    from app import auth
    kept = []
    gates = auth._enforce_dashboard_gates
    monkeypatch.setattr(auth, "_enforce_dashboard_gates",
                        # L38 · #631 · the gate takes the person asking too (B2's plans line is for a buyer)
                        lambda request, org, user=None: (kept.append(org), gates(request, org, user))[1])
    return kept


def test_a_press_in_flight_while_staff_approve_keeps_the_grant(make_org, add_user, login, monkeypatch):
    """Candidate 1. The press loaded the workspace (locked) before staff's Approve
    committed, and reached its row lock after. Its checks must read the row the
    lock protects, not the copy `require_user` loaded: without `populate_existing`
    it wrote `pending` over `approved` and locked an opened workspace again."""
    org = make_org()
    add_user(org["org_id"], "ppb-race@test.dev", "memberpass123")
    member = login("ppb-race@test.dev", "memberpass123")
    kept = _keep_the_workspace_loaded(monkeypatch)
    before = _leads()
    r = _press_while_held(member, org["org_id"],
                          "UPDATE organizations SET approval_status = 'approved', "
                          "trial_ends_at = now() + interval '7 days' WHERE id = :o")
    assert r.status_code == 409, r.text
    assert r.json()["detail"]["reason"] == billing_state.NONE
    assert _org(org["org_id"]).approval_status == "approved", (
        "the press re-locked a workspace staff had just opened")
    assert _leads() == before, "a request was filed for a workspace that already had access"
    assert member.get("/v1/logs").status_code == 200
    assert kept, "the press never loaded the workspace before its lock: the race was not set up"


def test_two_presses_at_once_file_one_demo_request(make_org, add_user, login, monkeypatch):
    """Candidate 1's other half. The first press is raw SQL here (it marks the row
    and files nothing), so every lead counted is the second press's: it must see
    the first one's `pending` and answer `created: false`, not email the founders
    a second time."""
    org = make_org()
    add_user(org["org_id"], "ppb-twice@test.dev", "memberpass123")
    member = login("ppb-twice@test.dev", "memberpass123")
    kept = _keep_the_workspace_loaded(monkeypatch)
    before = _leads()
    r = _press_while_held(member, org["org_id"],
                          "UPDATE organizations SET approval_status = 'pending' WHERE id = :o")
    assert r.status_code == 200, r.text
    body = r.json()
    assert {k: v for k, v in body.items() if k != "message"} == {"demo_requested": True, "created": False}
    assert body["message"].startswith("Your demo request is with our team."), body   # L36 (F1)
    assert _leads() == before, "the second press filed a second request (a second founder email)"
    assert kept, "the press never loaded the workspace before its lock: the race was not set up"


def test_an_approved_workspace_with_no_tier_still_closes_at_day_7(
        client, make_org, login, make_staff, staff_login):
    """Candidate 2. A workspace with no tier (seed_org's, every row from before
    billing) is queued as free, so the clock reads it as free too: one reading of
    "free" (`billing_state.is_free_tier`) for the queue, the trial lock, the
    capture gate and the usage card."""
    org = make_org()
    _set(org["org_id"], plan_tier=None, monthly_log_quota=None)
    assert billing_state.awaiting_approval(_org(org["org_id"]))
    approved_at = datetime.now(timezone.utc)
    r = _staff(make_staff, staff_login, role="operator").post(
        f"/admin/v1/organizations/{org['org_id']}/approve")
    assert r.status_code == 200, r.text
    row = _org(org["org_id"])
    assert row.plan_tier == "free" and row.monthly_log_quota == get_settings().quota_for("free"), (
        "approval left the tier unset, and config.py gives an unset tier unlimited events, "
        "seats and keys")

    # The readers, on a row whose tier is still unset (not the normaliser's work).
    _set(org["org_id"], plan_tier=None)
    row = _org(org["org_id"])
    day = timedelta(days=1)
    assert billing_state.dashboard_lock(row, approved_at + 6 * day) is None
    assert billing_state.capture_block(row, approved_at + 6 * day) is None
    after = approved_at + 7 * day + timedelta(seconds=5)
    ended = billing_state.dashboard_lock(row, after)
    assert ended is not None and ended.reason == billing_state.TRIAL_EXPIRED, (
        "an approved workspace with no tier ran past day 7")
    blocked = billing_state.capture_block(row, after)
    assert blocked is not None and blocked.reason == billing_state.TRIAL_EXPIRED

    c = login(org["admin_email"], org["admin_password"])
    assert c.get("/v1/usage").json()["quota"]["trial_active"] is True
    _set(org["org_id"], trial_ends_at=_days(-0.001))
    for r in (c.get("/v1/logs"), _ingest(client, org)):
        assert r.status_code == 402, r.text
        assert r.json()["detail"]["code"] == billing_state.TRIAL_EXPIRED, r.text
        # rework 2 · a window can be any length (Extend trial grants N days), so the
        # sentence names none: "7-day trial" was untrue of every other one.
        assert r.json()["detail"]["message"].startswith("Your demo has ended."), r.text
        assert "7-day" not in r.json()["detail"]["message"]


@pytest.mark.parametrize("held", ["suspended", "offboarded"])
def test_a_held_workspace_is_not_queued_and_no_grant_opens_it(make_org, make_staff, staff_login,
                                                              held):
    """Candidate 3. Auth refuses a suspended or offboarded workspace on every
    channel, so `dashboard_lock` never had to read either flag; the queue reads
    `access_lock`, and counted them "awaiting approval". They carry no access_lock
    now (the hold is the suspension), and every staff grant refuses them, saying
    which. A lifted suspension puts the workspace back: the rule is read again."""
    org = make_org()
    fields = {"suspended": True, "suspended_reason": "ppb"}
    if held == "offboarded":
        fields["deleted_at"] = datetime.now(timezone.utc)
    _set(org["org_id"], **fields)
    staff = _staff(make_staff, staff_login)

    def _listed():
        rows = staff.get("/admin/v1/organizations", params={"include_deleted": "true"}).json()
        return {o["id"]: o for o in rows}[org["org_id"]]

    assert _listed()["access_lock"] is None, "a held workspace is in the approvals queue and its count"
    assert staff.get(f"/admin/v1/organizations/{org['org_id']}/overview").json()["access_lock"] is None
    for path, body in (("approve", None), ("trial", {"days": 7}), ("plan", {"plan": "free"})):
        r = staff.post(f"/admin/v1/organizations/{org['org_id']}/{path}", json=body)
        assert r.status_code == 409, (path, r.text)
        assert r.json()["detail"]["code"] == held, (path, r.text)
    row = _org(org["org_id"])
    assert row.approval_status is None and row.trial_ends_at is None, "a refused grant wrote anyway"

    if held == "suspended":
        assert staff.post(f"/admin/v1/organizations/{org['org_id']}/enable").status_code == 200
        assert _listed()["access_lock"] == billing_state.ACCOUNT_PENDING
        r = staff.post(f"/admin/v1/organizations/{org['org_id']}/approve")
        assert r.status_code == 200, r.text


def test_the_lock_counts_what_the_workspace_already_recorded(client, make_org, login):
    """Candidate 4. "Recording starts when your workspace opens" is true only of a
    workspace with an empty ledger. One that recorded before P2 locked it is told
    how many events it holds, and its export still answers."""
    fresh = make_org()
    c = login(fresh["admin_email"], fresh["admin_password"])
    assert c.get("/v1/billing/access").json()["events_recorded"] == 0

    org = make_org(access="demo")
    for _ in range(3):
        assert _ingest(client, org).status_code == 202
    _set(org["org_id"], approval_status=None, trial_ends_at=None)   # an existing free one
    c = login(org["admin_email"], org["admin_password"])
    access = c.get("/v1/billing/access").json()
    assert access["locked"] is True and access["reason"] == billing_state.ACCOUNT_PENDING
    assert access["events_recorded"] == 3
    export = c.get("/v1/logs/export")
    assert export.status_code == 200 and export.json()["count"] == 3


def test_extend_trial_on_a_locked_workspace_opens_it_for_that_many_days(
        make_org, login, make_staff, staff_login):
    """Candidate 7. A stamp opens nothing since P2, so Extend trial on a workspace
    nobody approved moved a date the rule ignores. It grants now: approved, that
    many days from now, recorded; shortening a window that does not exist is
    refused. On an open demo it extends, as it always did, and grants nothing new."""
    org = make_org()
    staff = _staff(make_staff, staff_login, role="operator")
    r = staff.post(f"/admin/v1/organizations/{org['org_id']}/trial", json={"days": -3})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "not_open", r.text
    assert _org(org["org_id"]).approval_status is None

    before = datetime.now(timezone.utc)
    r = staff.post(f"/admin/v1/organizations/{org['org_id']}/trial", json={"days": 10})
    assert r.status_code == 200 and r.json()["approved"] is True, r.text
    row = _org(org["org_id"])
    assert row.approval_status == "approved" and row.plan_tier == "free"
    ends = row.trial_ends_at
    assert before + timedelta(days=10) <= ends <= datetime.now(timezone.utc) + timedelta(days=10)
    [action] = _staff_actions(org["org_id"], "org.trial.extend")
    assert action.detail["approved"] is True and action.chain_hash
    c = login(org["admin_email"], org["admin_password"])
    assert c.get("/v1/logs").status_code == 200

    r = staff.post(f"/admin/v1/organizations/{org['org_id']}/trial", json={"days": 2})
    assert r.status_code == 200 and r.json()["approved"] is False, r.text
    assert _org(org["org_id"]).trial_ends_at == ends + timedelta(days=2)


@pytest.mark.parametrize("state", ["open", "demo_ended", "evaluation_ended", "past_due", "incomplete"])
def test_book_a_demo_says_what_is_true_where_there_is_no_demo_to_book(make_org, login, state):
    """Candidate 8. The 409 said "already has access" to all of these. Each now
    carries its lock's code and a sentence that is true of it."""
    org = make_org()
    fields, reason, says = {
        "open": ({"approval_status": "approved", "plan_tier": "free", "trial_ends_at": _days(3)},
                 billing_state.NONE, "already has access"),
        "demo_ended": ({"approval_status": "approved", "plan_tier": "free",
                        "trial_ends_at": _days(-1)},
                       billing_state.TRIAL_EXPIRED, "has had its demo"),
        "evaluation_ended": ({"plan_tier": "premium", "evaluation_offer_id": "ppb-ended",
                              "evaluation_credit_limit": 50, "evaluation_credits_used": 0,
                              "evaluation_ends_at": _days(-1), "monthly_log_quota": None},
                             billing_state.EVALUATION_EXPIRED, "has had its evaluation"),
        "past_due": ({"plan_tier": "pro", "subscription_status": "past_due",
                      "past_due_since": _days(-30)},
                     billing_state.SUBSCRIPTION_PAST_DUE, "Update your payment method"),
        "incomplete": ({"plan_tier": "pro", "subscription_status": "incomplete"},
                       billing_state.SUBSCRIPTION_INCOMPLETE, "Finish setting up billing"),
    }[state]
    _set(org["org_id"], **fields)
    approval = _org(org["org_id"]).approval_status
    c = login(org["admin_email"], org["admin_password"])
    r = c.post("/v1/billing/demo-request")
    assert r.status_code == 409, r.text
    detail = r.json()["detail"]
    assert detail["code"] == "not_awaiting_approval" and detail["reason"] == reason, detail
    assert says in detail["message"], detail
    if state in ("demo_ended", "evaluation_ended"):
        assert "support@foxyaudit.tech" in detail["message"], "a finished demo is told to contact us"
    assert "already has access" not in detail["message"] or state == "open", detail
    assert _org(org["org_id"]).approval_status == approval, "a refused press wrote the row"


def test_a_locked_workspaces_key_reads_its_own_evidence_and_records_nothing(client, make_org):
    """Candidate 10, MAIN's reading of the owner's rule: payment opens the
    dashboard and the recording; the evidence already recorded is the customer's.
    So a locked workspace's API key still reads, every read is its own rows only
    (RLS: `require_org` scopes the transaction), and ingest refuses before
    writing. Two workspaces, so "its own" is a claim the test can fail."""
    mine, theirs = make_org(access="demo"), make_org(access="demo")
    hashes: dict = {"mine": set(), "theirs": set()}
    for who, org in (("mine", mine), ("theirs", theirs)):
        for _ in range(2):
            e = _event()
            assert client.post("/v1/logs/batch", headers=org["auth"], json=[e]).status_code == 202
            hashes[who].add(e["prompt_hash"])
    _set(mine["org_id"], approval_status=None, trial_ends_at=None)          # locked again

    before = _ledger_rows(mine["org_id"])
    _locked_by_this_rule(_ingest(client, mine))
    assert _ledger_rows(mine["org_id"]) == before, "a refused batch wrote a row"

    listed = client.get("/v1/logs", headers=mine["auth"])
    assert listed.status_code == 200, listed.text
    assert {row["prompt_hash"] for row in listed.json()["items"]} == hashes["mine"]
    for path in ("/v1/logs/breaches", "/v1/stats", "/v1/usage", "/v1/analytics/threats",
                 "/v1/analytics/timeseries", "/v1/analytics/by-agent", "/v1/logs/export",
                 "/v1/verify", "/v1/coverage", "/v1/anchors", "/v1/policies"):
        r = client.get(path, headers=mine["auth"])
        assert r.status_code == 200, (path, r.text)
        assert not any(h in r.text for h in hashes["theirs"]), f"{path} returned another tenant's row"
    export = client.get("/v1/logs/export", headers=mine["auth"]).json()
    assert {row["prompt_hash"] for row in export["logs"]} == hashes["mine"]


def test_the_fixture_makes_what_production_holds_and_every_grant_can_close(make_org):
    """Candidate 6. `make_org` used to hand every test an approved workspace with no
    window, a grant only seed_org writes and P2 can never lock, so the suite ran on
    a state production does not hold. Its default is now a workspace nobody
    approved (locked), and each grant a test can ask for is one the rules close:
    a demo at day 7, an evaluation at its window's end, a paid tier on a lapsed
    payment. A grant that could never lock is what this fails on."""
    from tests.integration.access_grants import GRANTS
    far = datetime.now(timezone.utc) + timedelta(days=400)
    plain = _org(make_org()["org_id"])
    assert billing_state.dashboard_lock(plain).reason == billing_state.ACCOUNT_PENDING, (
        "the fixture's default workspace is open: the suite runs on a grant production never wrote")
    assert set(GRANTS) == {"demo", "pro", "max", "premium", "evaluation"}
    for grant in GRANTS:
        row = _org(make_org(access=grant)["org_id"])
        assert billing_state.dashboard_lock(row) is None, f"{grant}: the grant does not open the workspace"
        if grant in ("demo", "evaluation"):
            lock = billing_state.dashboard_lock(row, far)
            assert lock is not None, f"{grant}: a grant that never ends"
        else:
            row.subscription_status = "past_due"           # a failed payment, past its grace
            row.past_due_since = datetime.now(timezone.utc) - timedelta(days=30)
            assert billing_state.dashboard_lock(row) is not None, f"{grant}: a paid grant no lapse closes"


# ── 11 · rework 2 (MAIN's whole-branch review after the rebase, 2026-10-15) ──

_PURCHASE = ("UPDATE organizations SET plan_tier = 'pro', subscription_status = 'active', "
             "paddle_subscription_id = 'sub_ppb_race', monthly_log_quota = 25000 WHERE id = :o")


@pytest.mark.parametrize("path,body", [("approve", None), ("plan", {"plan": "free", "from_tier": ""}),
                                       ("trial", {"days": 10})],
                         ids=["approve", "plan-free", "extend-trial"])
def test_a_staff_grant_in_flight_never_demotes_a_purchase(make_org, make_staff, staff_login,
                                                          path, body):
    """Item 1. The three staff paths that grant access loaded the workspace with
    db.get and wrote on that copy, so a Paddle webhook that upgraded it between the
    load and the write was overwritten: "free" and a 7-day window over "pro". The
    holder here plays the webhook: it holds the row, the staff request is made to
    wait on it, the purchase commits, and the request must read the purchase."""
    org = make_org()
    staff = _staff(make_staff, staff_login)
    r = _while_held(org["org_id"],
                    lambda: staff.post(f"/admin/v1/organizations/{org['org_id']}/{path}", json=body),
                    _PURCHASE)
    row = _org(org["org_id"])
    assert row.plan_tier == "pro" and row.monthly_log_quota == 25000, (
        f"{path}: a staff grant in flight demoted a purchase ({row.plan_tier})")
    assert row.approval_status is None, f"{path}: a paying workspace was put through the demo queue"
    if path == "approve":
        assert r.status_code == 409 and r.json()["detail"]["code"] == "not_pending", r.text
        assert row.trial_ends_at is None, "a paying workspace was put on a 7-day clock"
    elif path == "plan":
        assert r.status_code == 409 and r.json()["detail"]["code"] == "changed", r.text
        assert "now on Pro" in r.json()["detail"]["message"]
    else:
        assert r.status_code == 200 and r.json()["approved"] is False, r.text


def test_set_plan_acts_only_on_the_workspace_staff_saw(make_org, make_staff, staff_login):
    """The re-check under the lock, without the race: the console sends the tier it
    showed, and a workspace that changed since is refused, naming the change. A
    matching view still applies, and so does a request that sends none (the API,
    and M3b's deliberate downgrade of a paying workspace)."""
    org = make_org()
    _set(org["org_id"], plan_tier="max", subscription_status="active",
         paddle_subscription_id="sub_ppb_live")
    staff = _staff(make_staff, staff_login)
    url = f"/admin/v1/organizations/{org['org_id']}/plan"
    r = staff.post(url, json={"plan": "free", "from_tier": "free"})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "changed", r.text
    assert "now on Max" in r.json()["detail"]["message"]
    assert _org(org["org_id"]).plan_tier == "max", "a stale view moved the workspace"
    assert staff.post(url, json={"plan": "pro", "from_tier": "max"}).status_code == 200
    assert _org(org["org_id"]).plan_tier == "pro"
    assert staff.post(url, json={"plan": "free"}).status_code == 200
    assert _org(org["org_id"]).plan_tier == "free"


def test_an_approved_demo_is_never_uncapped(make_org, make_staff, staff_login):
    """Item 3. approve_demo filled the free quota only on an unset tier, so a stored
    "free" with no quota (NULL, unlimited) became an uncapped demo."""
    org = make_org()
    _set(org["org_id"], plan_tier="free", monthly_log_quota=None)
    r = _staff(make_staff, staff_login).post(f"/admin/v1/organizations/{org['org_id']}/approve")
    assert r.status_code == 200, r.text
    row = _org(org["org_id"])
    assert row.monthly_log_quota == get_settings().quota_for("free"), "an approved demo has no cap"
    assert get_settings().seat_limit_for(row.plan_tier) == get_settings().seat_limit_for("free")
    # A quota staff set by hand is theirs to keep.
    kept = make_org()
    _set(kept["org_id"], plan_tier="free", monthly_log_quota=1234)
    _staff(make_staff, staff_login).post(f"/admin/v1/organizations/{kept['org_id']}/approve")
    assert _org(kept["org_id"]).monthly_log_quota == 1234


def test_book_a_demo_keeps_an_existing_lead_and_adds_the_request_beside_it(make_org, add_user, login):
    """Item 4. One live lead per address, and the request used to rewrite it: an
    enterprise lead's company became the workspace's name and its source "demo".
    It is kept, and the request is a labelled note on it."""
    org = make_org()
    _set(org["org_id"], name="Workspace Name Ltd")
    add_user(org["org_id"], "ppb-lead@test.dev", "memberpass123")
    with SessionLocal() as db:
        db.add(MarketingLead(email="ppb-lead@test.dev", name="Dr Lead", company="Big Hospital",
                             source="enterprise", subject="Enterprise pilot",
                             message="We want a pilot for three wards.", utm_campaign="spring"))
        db.commit()
    member = login("ppb-lead@test.dev", "memberpass123")
    assert member.post("/v1/billing/demo-request").status_code == 200
    with SessionLocal() as db:
        [lead] = db.execute(select(MarketingLead).where(
            MarketingLead.email == "ppb-lead@test.dev")).scalars().all()
        assert (lead.name, lead.company, lead.source, lead.subject, lead.utm_campaign) == (
            "Dr Lead", "Big Hospital", "enterprise", "Enterprise pilot", "spring"), "the lead was rewritten"
        assert lead.message.startswith("We want a pilot for three wards."), "the lead's own message was lost"
        assert "--- demo request from the app ---" in lead.message, "the request is not beside the lead"
        assert org["org_id"] in lead.message
    assert _org(org["org_id"]).approval_status == "pending"


@pytest.mark.parametrize("tier", ["free", None], ids=["free", "no-tier"])
def test_extend_never_puts_an_end_on_an_open_ended_grant(make_org, make_staff, staff_login, tier):
    """Item 5. An approved free workspace with no window (seed_org makes them) has
    nothing to extend; writing now+days gave it an end, so "extend" closed it."""
    org = make_org()
    _set(org["org_id"], plan_tier=tier, approval_status="approved", trial_ends_at=None)
    staff = _staff(make_staff, staff_login, role="operator")
    for days in (14, -3):
        r = staff.post(f"/admin/v1/organizations/{org['org_id']}/trial", json={"days": days})
        assert r.status_code == 409 and r.json()["detail"]["code"] == "open_ended", r.text
    assert _org(org["org_id"]).trial_ends_at is None, "an open-ended grant was given an end"


def test_no_lock_sentence_promises_a_free_tier_or_a_length():
    """Items 8 and 9: there is no free tier, and a demo's window can be any length."""
    from app import billing_state as bs
    for msg in (bs._TRIAL_EXPIRED_MESSAGE, bs._CHOOSE_A_PLAN_MESSAGE, bs._DEMO_REQUESTED_MESSAGE):
        assert "free tier" not in msg.lower() and "7-day trial" not in msg, msg
    # card_lock's sentence (the gate is dormant here, so read from the module that writes it)
    src = pathlib.Path(bs.__file__).read_text(encoding="utf-8")
    assert "free tier stays free" not in src, "card_lock still promises a free tier"
    assert "Your card is verified, not charged." in src
