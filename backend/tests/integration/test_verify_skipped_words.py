"""#547 · a ledger too long to check in one request says so, and offers no "partial window" no route accepts.

Above 50,000 rows `verify_chain` skips the recompute (`ok` None, never clean), and both readers, the customer's
`GET /v1/verify` and the console's `GET /admin/v1/organizations/{id}/verify`, appended ", use partial window": no route
takes a window. The answer is now the skip's own words. `verify_chain` is stood in for here, so the test needs no
50,001 rows.
"""

from __future__ import annotations

SKIPPED = (None, None, "chain too long for full verify")


def test_the_customers_verify_says_too_long_and_offers_no_window(make_org, client, monkeypatch):
    from app.routers import verify
    # L54 rework 1, R2 · the route asks for the checkpoint path (`from_checkpoint=True`); the stub takes it.
    monkeypatch.setattr(verify, "verify_chain", lambda db, org_id, **kw: SKIPPED)
    org = make_org(access="demo")
    r = client.get("/v1/verify", headers=org["auth"])
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is False and body["detail"] == "chain too long for full verify", body
    assert "window" not in body["detail"]


def test_the_consoles_org_verify_says_too_long_and_offers_no_window(make_org, make_staff, staff_login, monkeypatch):
    from app.routers import admin_orgs
    monkeypatch.setattr(admin_orgs, "verify_chain", lambda db, org_id: SKIPPED)
    org = make_org(access="demo")
    staff = make_staff(role="viewer")
    r = staff_login(staff["email"], staff["password"]).get(f"/admin/v1/organizations/{org['org_id']}/verify")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["ok"] is False and body["detail"] == "chain too long for full verify", body
    assert "window" not in body["detail"]
