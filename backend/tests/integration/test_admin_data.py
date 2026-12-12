"""Generic staff data browser (Phase 4 #3) — view/search/edit/delete across
the platform's tables, gated by a strict server-side per-table allowlist.

The hard security invariant this file proves: audit_logs, admin_actions,
chain_anchors, stripe_events and (#499) invoices can NEVER be mutated through this
surface (hash-chain integrity, append-only audit trail, external-receipt tables,
the records revenue is read from), no matter what role is calling. Every other mutation must (a) reject fields not
on that table's editable allowlist and (b) write exactly one admin_actions row.
"""

from __future__ import annotations

import hashlib
import uuid

from app.db import SessionLocal
from app.models import AdminAction, ApiKey, MarketingLead, StaffUser, User, UserSession


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


LOCKED_TABLES = ("audit_logs", "admin_actions", "chain_anchors", "stripe_events", "invoices")


# ─────────────────────────────── auth / role gates ────────────────────────────

def test_requires_staff_session(client):
    assert client.get("/admin/v1/data/tables").status_code == 401
    assert client.get("/admin/v1/data/marketing_leads").status_code == 401
    assert client.patch("/admin/v1/data/marketing_leads/x", json={"fields": {}}).status_code == 401
    assert client.delete("/admin/v1/data/marketing_leads/x").status_code == 401


def test_customer_session_rejected(make_org, login):
    a = make_org()
    ca = login(a["admin_email"], a["admin_password"])
    assert ca.get("/admin/v1/data/tables").status_code == 401


def test_viewer_can_read_but_not_mutate(make_staff, staff_login, client):
    s = make_staff(role="viewer")
    cv = staff_login(s["email"], s["password"])
    assert cv.get("/admin/v1/data/tables").status_code == 200
    assert cv.get("/admin/v1/data/marketing_leads").status_code == 200

    client.post("/v1/leads", json={"email": "viewer-target@corp.com"})
    db = SessionLocal()
    lead_id = str(db.query(MarketingLead).filter(
        MarketingLead.email == "viewer-target@corp.com").one().id)
    db.close()

    assert cv.patch(f"/admin/v1/data/marketing_leads/{lead_id}",
                     json={"fields": {"status": "trial"}}).status_code == 403
    assert cv.delete(f"/admin/v1/data/marketing_leads/{lead_id}").status_code == 403


def test_unknown_table_404s(make_staff, staff_login):
    s = make_staff(role="operator")
    co = staff_login(s["email"], s["password"])
    assert co.get("/admin/v1/data/not_a_real_table").status_code == 404
    assert co.patch("/admin/v1/data/not_a_real_table/x", json={"fields": {}}).status_code == 404
    assert co.delete("/admin/v1/data/not_a_real_table/x").status_code == 404


# ───────────────────────── the 5 tables that can NEVER mutate ─────────────────

def test_locked_tables_reject_patch_and_delete(make_staff, staff_login):
    s = make_staff(role="superadmin")   # even the highest role — this must not matter
    cs = staff_login(s["email"], s["password"])
    for table in LOCKED_TABLES:
        assert cs.get(f"/admin/v1/data/{table}").status_code == 200, f"{table} should still be viewable"
        assert cs.patch(f"/admin/v1/data/{table}/00000000-0000-0000-0000-000000000000",
                         json={"fields": {"status": "x"}}).status_code == 403, f"{table} must reject PATCH"
        assert cs.delete(f"/admin/v1/data/{table}/00000000-0000-0000-0000-000000000000"
                          ).status_code == 403, f"{table} must reject DELETE"


def test_an_invoice_is_read_only_for_staff(make_staff, staff_login, make_org):
    """#499 (the owner, 2026-10-15: lock invoices). `/v1/revenue` sums the paid rows of
    this table, so a status flipped to "paid", or a row deleted, moved reported revenue.
    A real row, so a refusal cannot be a 404 for a missing one: even a superadmin with
    step-up is refused both, the row is unchanged, and the listing says read-only."""
    from app import billing_state
    from app.models import Invoice, Organization

    a = make_org()
    with SessionLocal() as db:
        billing_state.record_payment(db, db.get(Organization, uuid.UUID(a["org_id"])),
                                     provider="manual", reference="INV-499", status="open",
                                     amount_cents=4900)
        db.commit()
        inv = db.query(Invoice).filter(Invoice.provider_ref == "INV-499").one()
        inv_id, before = str(inv.id), (inv.status, inv.amount_cents)

    s = make_staff(role="superadmin")
    cs = staff_login(s["email"], s["password"])
    listed = {t["table"]: t for t in cs.get("/admin/v1/data/tables").json()}
    assert listed["invoices"]["editable"] is False and listed["invoices"]["deletable"] is False
    assert cs.patch(f"/admin/v1/data/invoices/{inv_id}",
                    json={"fields": {"status": "paid"}}).status_code == 403
    assert cs.delete(f"/admin/v1/data/invoices/{inv_id}").status_code == 403
    with SessionLocal() as db:
        row = db.get(Invoice, uuid.UUID(inv_id))
        assert row is not None and (row.status, row.amount_cents) == before
        assert db.query(AdminAction).filter(AdminAction.action.like("data.%.invoices")).count() == 0


def test_organizations_and_staff_users_are_view_only_here(make_staff, staff_login, make_org):
    """These have DEDICATED mutation endpoints (suspend/enable, disable) — the
    generic browser must not offer a second, uncontrolled path to change them."""
    s = make_staff(role="superadmin")
    cs = staff_login(s["email"], s["password"])
    a = make_org()
    assert cs.get("/admin/v1/data/organizations").status_code == 200
    assert cs.patch(f"/admin/v1/data/organizations/{a['org_id']}",
                     json={"fields": {"suspended": True}}).status_code == 403
    assert cs.get("/admin/v1/data/staff_users").status_code == 200
    assert cs.patch(f"/admin/v1/data/staff_users/{s['id']}",
                     json={"fields": {"platform_role": "superadmin"}}).status_code == 403


def test_api_key_status_is_not_editable_here(make_org, make_staff, staff_login):
    """Regression: status and revoked_at are a paired field the audited
    DELETE /v1/keys/{id} route sets together. Editing status alone here would
    silently un-revoke a live credential without touching revoked_at."""
    a = make_org()
    db = SessionLocal()
    try:
        key_id = str(db.query(ApiKey).filter(ApiKey.org_id == a["org_id"]).one().id)
    finally:
        db.close()
    co = staff_login(make_staff(role="superadmin")["email"], "staffpass123")
    r = co.patch(f"/admin/v1/data/api_keys/{key_id}", json={"fields": {"status": "active"}})
    assert r.status_code == 403


# ────────────────────────── sensitive fields never leak ───────────────────────

def test_password_and_key_hashes_never_returned(make_org, make_staff, staff_login):
    a = make_org()
    co = staff_login(make_staff(role="operator")["email"], "staffpass123")
    users_resp = co.get("/admin/v1/data/users?q=" + a["admin_email"]).json()
    assert users_resp["rows"], "expected the seeded admin user to be found"
    assert "password_hash" not in users_resp["rows"][0]

    keys_resp = co.get("/admin/v1/data/api_keys").json()
    if keys_resp["rows"]:
        assert "key_hash" not in keys_resp["rows"][0]
        assert "pepper_id" not in keys_resp["rows"][0]          # #417

    orgs_resp = co.get("/admin/v1/data/organizations").json()
    assert "api_key_hash" not in orgs_resp["rows"][0]


def test_the_public_link_tokens_never_returned(make_org, make_staff, staff_login):
    """L55 rework 1 (R9) · a workspace's badge and share-link tokens open its public pages; the customer cannot see a
    staff read (it records nothing), so no staff role reads either here. The console reads neither."""
    from sqlalchemy import text
    from app.db import engine
    a = make_org()
    badge, share = "canary-badge-" + uuid.uuid4().hex, "canary-share-" + uuid.uuid4().hex
    with engine.begin() as conn:
        conn.execute(text("UPDATE organizations SET public_badge_token = :b, public_proof_token = :s WHERE id = :o"),
                     {"b": badge, "s": share, "o": a["org_id"]})
    cv = staff_login(make_staff(role="viewer")["email"], "staffpass123")
    r = cv.get("/admin/v1/data/organizations")
    assert r.status_code == 200 and r.json()["rows"], r.text
    for row in r.json()["rows"]:
        assert "public_badge_token" not in row and "public_proof_token" not in row, sorted(row)
    assert badge not in r.text and share not in r.text


def test_code_and_reset_hashes_never_returned(make_org, make_staff, staff_login, client):
    """#458 · iris-b7 S2 · a viewer was served `mfa_code_hash`, and a 6-digit code's hash is reversed offline in
    under a second; `/v1/auth/mfa` then signs in with the email and the code alone. Real codes and real reset
    tokens, made by the real flows, so "not in the row" cannot mean "never set"."""
    org = make_org()
    target = make_staff()
    db = SessionLocal()
    try:
        db.query(User).filter(User.email == org["admin_email"]).one().mfa_enabled = True
        db.query(StaffUser).filter(StaffUser.email == target["email"]).one().mfa_enabled = True
        db.commit()
    finally:
        db.close()
    assert client.post("/v1/auth/login", json={"email": org["admin_email"],
                                               "password": org["admin_password"]}).json().get("mfa_required")
    assert client.post("/v1/auth/forgot-password", json={"email": org["admin_email"]}).status_code == 200
    assert client.post("/admin/v1/auth/login", json={"email": target["email"],
                                                     "password": target["password"]}).json().get("mfa_required")
    assert client.post("/admin/v1/auth/forgot-password", json={"email": target["email"]}).status_code == 200
    db = SessionLocal()
    try:
        for row in (db.query(User).filter(User.email == org["admin_email"]).one(),
                    db.query(StaffUser).filter(StaffUser.email == target["email"]).one()):
            assert row.mfa_code_hash and row.reset_token_hash and row.mfa_challenge_hash, (
                "the flows set no code, challenge or reset token to withhold")
    finally:
        db.close()

    viewer = staff_login(make_staff(role="viewer")["email"], "staffpass123")
    for table, email in (("users", org["admin_email"]), ("staff_users", target["email"])):
        rows = viewer.get(f"/admin/v1/data/{table}?q={email}").json()["rows"]
        assert rows, f"expected {email} in {table}"
        served = sorted(k for k in rows[0] if k.endswith(("code_hash", "token_hash", "challenge_hash")))
        assert not served, f"{table} served {served} to a viewer"
        assert "mfa_code_expires_at" in rows[0], "the browser stopped serving the row at all"


# ───────────────────────────── editable-field allowlist ───────────────────────

def test_edit_rejects_fields_outside_the_allowlist(make_org, make_staff, staff_login):
    a = make_org()
    co = staff_login(make_staff(role="operator")["email"], "staffpass123")
    db = SessionLocal()
    user_id = str(db.query(User).filter(User.org_id == a["org_id"]).one().id)
    db.close()

    r = co.patch(f"/admin/v1/data/users/{user_id}",
                 json={"fields": {"password_hash": "hacked"}})
    assert r.status_code == 400
    r2 = co.patch(f"/admin/v1/data/users/{user_id}",
                  json={"fields": {"role": "member"}})
    assert r2.status_code == 200


def test_edit_writes_one_admin_action_and_applies(client, make_staff, staff_login):
    client.post("/v1/leads", json={"email": "edit-target@corp.com", "name": "Old Name"})
    db = SessionLocal()
    lead = db.query(MarketingLead).filter(MarketingLead.email == "edit-target@corp.com").one()
    lead_id = str(lead.id)
    db.close()

    co = staff_login(make_staff(role="operator")["email"], "staffpass123")
    r = co.patch(f"/admin/v1/data/marketing_leads/{lead_id}",
                 json={"fields": {"name": "New Name", "status": "trial"}})
    assert r.status_code == 200

    db = SessionLocal()
    lead = db.query(MarketingLead).filter(MarketingLead.id == lead.id).one()
    assert lead.name == "New Name" and lead.status == "trial"
    actions = db.query(AdminAction).filter(AdminAction.target_id == lead_id).all()
    assert len(actions) == 1
    assert actions[0].action == "data.edit.marketing_leads"
    db.close()


def _user_id(org) -> str:
    db = SessionLocal()
    try:
        return str(db.query(User).filter(User.email == org["admin_email"]).one().id)
    finally:
        db.close()


def _live_sessions(user_id: str) -> int:
    db = SessionLocal()
    try:
        return db.query(UserSession).filter(UserSession.user_id == uuid.UUID(user_id),
                                            UserSession.revoked_at.is_(None)).count()
    finally:
        db.close()


def test_580_re_enabling_a_user_in_the_browser_ends_their_sessions(make_org, login, make_staff, staff_login):
    """#580, #503's rule: disabling holds a user's sessions only while the flag is set, and re-enabling must not
    bring them back. The workspace admin's re-enable (`auth_human.enable_user`) ends them; the browser's did not."""
    org = make_org(access="demo")
    session = login(org["admin_email"], org["admin_password"], with_step_up=False)
    assert session.get("/v1/auth/me").status_code == 200
    uid = _user_id(org)
    co = staff_login(make_staff(role="operator")["email"], "staffpass123")
    assert co.patch(f"/admin/v1/data/users/{uid}", json={"fields": {"disabled": True}}).status_code == 200
    assert session.get("/v1/auth/me").status_code != 200, "a disabled user's session still worked"
    assert co.patch(f"/admin/v1/data/users/{uid}", json={"fields": {"disabled": False}}).status_code == 200
    assert _live_sessions(uid) == 0, "the re-enable left the user's old sessions live"
    assert session.get("/v1/auth/me").status_code == 401, "re-enabling brought the old session back"


def test_580_an_edit_that_does_not_re_enable_ends_no_session(make_org, login, make_staff, staff_login):
    """The control: an edit of a user who was never disabled (a role, or `disabled: false` again) signs no one out."""
    org = make_org(access="demo")
    session = login(org["admin_email"], org["admin_password"], with_step_up=False)
    uid = _user_id(org)
    co = staff_login(make_staff(role="operator")["email"], "staffpass123")
    assert co.patch(f"/admin/v1/data/users/{uid}", json={"fields": {"disabled": False}}).status_code == 200
    assert co.patch(f"/admin/v1/data/users/{uid}", json={"fields": {"role": "admin"}}).status_code == 200
    assert _live_sessions(uid) == 1
    assert session.get("/v1/auth/me").status_code == 200


# ────────────────────────────────── delete ─────────────────────────────────────

def test_delete_removes_row_and_writes_snapshot(client, make_staff, staff_login):
    client.post("/v1/leads", json={"email": "delete-target@corp.com"})
    db = SessionLocal()
    lead_id = str(db.query(MarketingLead).filter(
        MarketingLead.email == "delete-target@corp.com").one().id)
    db.close()

    co = staff_login(make_staff(role="operator")["email"], "staffpass123")
    r = co.delete(f"/admin/v1/data/marketing_leads/{lead_id}")
    assert r.status_code == 200

    db = SessionLocal()
    assert db.query(MarketingLead).filter(MarketingLead.id == lead_id).first() is None
    action = db.query(AdminAction).filter(
        AdminAction.target_id == lead_id, AdminAction.action == "data.delete.marketing_leads").one()
    assert action.detail and "snapshot" in action.detail
    assert action.detail["snapshot"]["email"] == "delete-target@corp.com"
    db.close()


# ──────────────────────────────── search / filter ──────────────────────────────

def test_free_text_search_matches_substring(client, make_staff, staff_login):
    client.post("/v1/leads", json={"email": "findme@uniquecorp.com", "company": "Unique Corp"})
    client.post("/v1/leads", json={"email": "other@example.com", "company": "Example Inc"})
    co = staff_login(make_staff(role="viewer")["email"], "staffpass123")
    r = co.get("/admin/v1/data/marketing_leads?q=uniquecorp")
    assert r.status_code == 200
    rows = r.json()["rows"]
    assert len(rows) == 1 and rows[0]["email"] == "findme@uniquecorp.com"


def test_column_filter_exact_match(make_org, client, make_staff, staff_login):
    a, b = make_org(access="demo"), make_org(access="demo")
    rows = [{"prompt_hash": _h("p"), "response_hash": _h("r"), "token_count": 1, "policy_tag": "x"}]
    assert client.post("/v1/logs/batch", json=rows, headers=a["auth"]).status_code == 202
    co = staff_login(make_staff(role="viewer")["email"], "staffpass123")
    r = co.get(f"/admin/v1/data/audit_logs?col_org_id={a['org_id']}")
    assert r.status_code == 200
    result = r.json()["rows"]
    assert len(result) == 1
    assert all(row["org_id"] == a["org_id"] for row in result)


def test_col_filter_cannot_target_hash_columns(make_org, make_staff, staff_login):
    """Regression: col_password_hash / col_key_hash must never be usable as an
    exact-match filter — even though the hash value itself is stripped from
    the response body, filtering on it would let a caller confirm a guessed
    hash matches a real row (total>0) without ever seeing the hash returned,
    a side-channel oracle around the same secret _NEVER_EXPOSE protects."""
    a = make_org()
    db = SessionLocal()
    try:
        user = db.query(User).filter(User.org_id == a["org_id"]).one()
        real_password_hash = user.password_hash
        key_row = db.query(ApiKey).filter(ApiKey.org_id == a["org_id"]).one()
        real_key_hash = key_row.key_hash
    finally:
        db.close()

    co = staff_login(make_staff(role="viewer")["email"], "staffpass123")
    baseline = co.get("/admin/v1/data/users").json()["total"]
    filtered = co.get(f"/admin/v1/data/users?col_password_hash={real_password_hash}").json()
    assert filtered["total"] == baseline, "the filter must be ignored, not applied"

    baseline_keys = co.get("/admin/v1/data/api_keys").json()["total"]
    filtered_keys = co.get(f"/admin/v1/data/api_keys?col_key_hash={real_key_hash}").json()
    assert filtered_keys["total"] == baseline_keys, "the filter must be ignored, not applied"



# ── #136 · a nullable text column cleared to empty stores NULL ──────────────
def _editable_text_columns():
    """Every editable column that is text, with its nullability - read off the
    registry and the models, never a hand list, so the rule is proven over
    whatever the browser can edit today."""
    from sqlalchemy import inspect
    from app.routers.admin_data import TABLE_REGISTRY
    out = []
    for table, spec in TABLE_REGISTRY.items():
        mapper = inspect(spec["model"])
        for name in spec["editable"]:
            col = mapper.columns[name]
            if col.type.python_type is str:
                out.append((table, name, bool(col.nullable), col))
    return out


def test_coerce_turns_an_emptied_nullable_text_into_null_and_leaves_not_null_text_alone():
    from app.routers.admin_data import _coerce
    cols = _editable_text_columns()
    assert any(nullable for _t, _n, nullable, _c in cols), "no nullable text column is editable - the premise moved"
    assert any(not nullable for _t, _n, nullable, _c in cols)
    for table, name, nullable, col in cols:
        for emptied in ("", "   ", "	"):
            got = _coerce(col, emptied)
            if nullable:
                assert got is None, f"{table}.{name} stored {got!r} for an emptied field"
            else:
                assert got == emptied, f"{table}.{name} is NOT NULL and must keep what was sent"
        assert _coerce(col, " Acme ") == " Acme ", "a real value is passed through untouched"
        assert _coerce(col, None) is None


def test_clearing_a_leads_company_in_the_browser_stores_null(make_staff, staff_login, client):
    client.post("/v1/leads", json={"email": "cleared-company@corp.com", "company": "Acme"})
    db = SessionLocal()
    lead = db.query(MarketingLead).filter(MarketingLead.email == "cleared-company@corp.com").one()
    lead_id = str(lead.id)
    assert lead.company == "Acme"
    db.close()
    s = make_staff(role="operator")
    co = staff_login(s["email"], s["password"])
    r = co.patch(f"/admin/v1/data/marketing_leads/{lead_id}", json={"fields": {"company": ""}})
    assert r.status_code == 200, r.text
    db = SessionLocal()
    assert db.get(MarketingLead, lead.id).company is None, "an emptied nullable text field stored \"\""
    db.close()
