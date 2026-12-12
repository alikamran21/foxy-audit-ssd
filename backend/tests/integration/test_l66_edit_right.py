"""L66 · the Company profile's edit right (plans/l66-company-profile.md, D2 and Amendment 1, M1).

Admins hold it. An admin may grant it to a member and take it back, with the step-up a role change takes; an admin
target is refused, since admins always hold it. Everyone else views. A demoted admin loses it unless it is granted.
Granting and revoking are account actions.
"""

from __future__ import annotations

from sqlalchemy import text

from app.db import engine

COMPANY = {"expected_version": 0, "industry": "healthcare", "rules": ["HIPAA"], "regions": ["us"]}


def _setup(make_org, add_user, login):
    org = make_org(access="demo")
    add_user(org["org_id"], "member@test.dev", "memberpass123")
    admin = login(org["admin_email"], org["admin_password"])
    member = login("member@test.dev", "memberpass123")
    ids = {u["email"]: u["id"] for u in admin.get("/v1/auth/users").json()}
    return org, admin, member, ids


def _write(client, version=0, **kw):
    return client.put("/v1/profile", json=dict(COMPANY, expected_version=version, **kw))


def _actions(org_id) -> list[tuple[str, str | None]]:
    with engine.connect() as conn:
        return [tuple(r) for r in conn.execute(text(
            "SELECT action, target FROM account_actions WHERE org_id = :o AND action LIKE 'member.profile%' "
            "ORDER BY created_at"), {"o": org_id})]


def test_an_admin_writes_and_a_member_without_the_right_views(make_org, add_user, login):
    org, admin, member, _ids = _setup(make_org, add_user, login)
    assert _write(member).status_code == 403
    assert member.get("/v1/profile").status_code == 200
    assert _write(admin).status_code == 200
    assert member.get("/v1/profile").json()["company"]["industry"] == "healthcare"
    assert member.get("/v1/profile/history").status_code == 200


def test_a_granted_member_writes_and_a_revoked_one_does_not(make_org, add_user, login):
    org, admin, member, ids = _setup(make_org, add_user, login)
    uid = ids["member@test.dev"]
    r = admin.post(f"/v1/auth/users/{uid}/profile-editor", json={"editor": True})
    assert r.status_code == 200 and r.json()["profile_editor"] is True, r.text
    assert member.get("/v1/auth/me").json()["profile_editor"] is True
    assert _write(member).status_code == 200
    r = admin.post(f"/v1/auth/users/{uid}/profile-editor", json={"editor": False})
    assert r.status_code == 200 and r.json()["profile_editor"] is False, r.text
    assert member.get("/v1/auth/me").json()["profile_editor"] is False
    assert _write(member, version=1, industry="legal").status_code == 403
    assert _actions(org["org_id"]) == [("member.profile_editor_grant", "member@test.dev"),
                                       ("member.profile_editor_revoke", "member@test.dev")]


def test_a_grant_that_changes_nothing_records_nothing(make_org, add_user, login):
    org, admin, _member, ids = _setup(make_org, add_user, login)
    r = admin.post(f"/v1/auth/users/{ids['member@test.dev']}/profile-editor", json={"editor": False})
    assert r.status_code == 200 and r.json()["status"] == "unchanged", r.text
    assert _actions(org["org_id"]) == []


def test_an_admin_target_is_refused_because_admins_always_hold_it(make_org, add_user, login):
    org, admin, _member, ids = _setup(make_org, add_user, login)
    r = admin.post(f"/v1/auth/users/{ids[org['admin_email']]}/profile-editor", json={"editor": False})
    assert r.status_code == 409, r.text
    assert admin.get("/v1/auth/me").json()["profile_editor"] is True


def test_granting_takes_an_admin_and_the_step_up(make_org, add_user, login):
    org = make_org(access="demo")
    add_user(org["org_id"], "member@test.dev", "memberpass123")
    add_user(org["org_id"], "other@test.dev", "otherpass123")
    admin = login(org["admin_email"], org["admin_password"], with_step_up=False)
    ids = {u["email"]: u["id"] for u in admin.get("/v1/auth/users").json()}
    r = admin.post(f"/v1/auth/users/{ids['member@test.dev']}/profile-editor", json={"editor": True})
    assert r.status_code == 403 and "step_up_required" in r.text, r.text
    member = login("member@test.dev", "memberpass123")
    r = member.post(f"/v1/auth/users/{ids['other@test.dev']}/profile-editor", json={"editor": True})
    assert r.status_code == 403, r.text
    assert _actions(org["org_id"]) == []


def test_another_workspaces_admin_cannot_grant_here(make_org, add_user, login):
    org, _admin, member, ids = _setup(make_org, add_user, login)
    other = make_org(access="demo")
    stranger = login(other["admin_email"], other["admin_password"])
    r = stranger.post(f"/v1/auth/users/{ids['member@test.dev']}/profile-editor", json={"editor": True})
    assert r.status_code == 404, r.text
    assert member.get("/v1/auth/me").json()["profile_editor"] is False


def test_the_users_list_says_who_holds_the_right(make_org, add_user, login):
    org, admin, _member, ids = _setup(make_org, add_user, login)
    admin.post(f"/v1/auth/users/{ids['member@test.dev']}/profile-editor", json={"editor": True})
    add_user(org["org_id"], "viewer@test.dev", "viewerpass123")
    held = {u["email"]: u["profile_editor"] for u in admin.get("/v1/auth/users").json()}
    assert held == {org["admin_email"]: True, "member@test.dev": True, "viewer@test.dev": False}


def test_the_last_admin_keeps_the_right(make_org, add_user, login):
    org, admin, _member, ids = _setup(make_org, add_user, login)
    r = admin.post(f"/v1/auth/users/{ids[org['admin_email']]}/role", json={"role": "member"})
    assert r.status_code == 400, r.text
    assert _write(admin).status_code == 200


def test_a_demoted_admin_loses_the_right_unless_granted(make_org, add_user, login):
    org, admin, member, ids = _setup(make_org, add_user, login)
    uid = ids["member@test.dev"]
    admin.post(f"/v1/auth/users/{uid}/profile-editor", json={"editor": True})
    assert admin.post(f"/v1/auth/users/{uid}/role", json={"role": "admin"}).status_code == 200
    assert _write(member).status_code == 200
    assert admin.post(f"/v1/auth/users/{uid}/role", json={"role": "member"}).status_code == 200
    assert member.get("/v1/auth/me").json()["profile_editor"] is False
    assert _write(member, version=1, industry="legal").status_code == 403
