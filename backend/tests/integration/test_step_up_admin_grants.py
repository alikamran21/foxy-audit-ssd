"""#445 · creating an ADMIN user, and creating an API key, need the step-up code.

Changing a role and deleting a key were step-up gated, and regenerating the key asks its own emailed code, but
`POST /v1/auth/users` with `role: "admin"` and `POST /v1/keys` needed an admin session and nothing more — so a
session made from a leaked SDK key (#421) could add a permanent admin, or a key of its own choosing. Both now
answer 403 `step_up_required` without a live grant, the answer the dashboard and the desktop already turn into
the emailed-code prompt. A member invite is unchanged.
"""

from __future__ import annotations

import pytest


@pytest.fixture
def admin_without_grant(make_org, login):
    org = make_org(access="pro")
    return org, login(org["admin_email"], org["admin_password"], with_step_up=False)


def test_an_admin_user_cannot_be_created_without_a_step_up_grant(admin_without_grant):
    _org, c = admin_without_grant
    r = c.post("/v1/auth/users", json={"email": "second-admin@example.test", "role": "admin"})
    assert r.status_code == 403 and r.json()["detail"] == "step_up_required", r.text
    listed = {u["email"] for u in c.get("/v1/auth/users").json()}
    assert "second-admin@example.test" not in listed, "the refused request created the user anyway"


def test_an_api_key_cannot_be_created_without_a_step_up_grant(admin_without_grant):
    _org, c = admin_without_grant
    before = len(c.get("/v1/keys").json())
    r = c.post("/v1/keys", json={"name": "no-grant"})
    assert r.status_code == 403 and r.json()["detail"] == "step_up_required", r.text
    assert len(c.get("/v1/keys").json()) == before, "the refused request minted a key anyway"


def test_with_the_grant_both_go_through(admin_without_grant, step_up_user):
    _org, c = admin_without_grant
    step_up_user(c)
    r = c.post("/v1/auth/users", json={"email": "granted-admin@example.test", "role": "admin"})
    assert r.status_code == 200 and r.json()["role"] == "admin", r.text
    r = c.post("/v1/keys", json={"name": "granted"})
    assert r.status_code == 200 and r.json()["api_key"], r.text


def test_a_member_invite_needs_no_code(admin_without_grant):
    _org, c = admin_without_grant
    r = c.post("/v1/auth/users", json={"email": "teammate@example.test", "role": "member"})
    assert r.status_code == 200 and r.json()["role"] == "member", r.text


def test_the_role_is_read_before_the_gate_so_a_spelling_cannot_slip_past(admin_without_grant):
    """`role` is normalised (`strip().lower()`) before it is checked; " ADMIN " is the admin role."""
    _org, c = admin_without_grant
    r = c.post("/v1/auth/users", json={"email": "spelled-admin@example.test", "role": " ADMIN "})
    assert r.status_code == 403 and r.json()["detail"] == "step_up_required", r.text
