"""L66 · the Company profile's API (plans/l66-company-profile.md, Step 0 item 5 and Amendment 1, M2 to M4).

GET /v1/profile               a session (everyone views) or an SDK key (codes only, M3); `?at=` for a session
PUT /v1/profile               the company part, with the edit right and `expected_version`
PUT /v1/systems/{id}/profile  one system's part; refused on a retired system (M3)
GET /v1/profile/history       every version with its hashes, and whether the chain recomputes
GET /admin/v1/organizations/{id}/profile   staff, read only
Before the first version every read answers with an honest empty profile (M3). Every saved version also writes a
`profile.update` account action naming the scope and the version, never an answer (M2).
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app.db import engine

COMPANY = {"industry": "other", "industry_other": "Veterinary chains",
           "rules": ["GDPR", "HIPAA", "NIST_AI_RMF"], "rules_other": ["Kennel licence rule"],
           "regions": ["eu_eea", "uae"], "regions_other": ["Switzerland"]}
SYSTEM = {"use": "other", "use_other": "Pet triage helper", "data_kinds": ["health_records", "names", "faces"],
          "data_kinds_other": ["Pet microchip ids"], "eu_ai_act_level": "high_risk"}
OTHER_TEXT = ("Veterinary chains", "Kennel licence rule", "Switzerland", "Pet triage helper", "Pet microchip ids")


def _org(make_org, login):
    org = make_org(access="demo")
    return org, login(org["admin_email"], org["admin_password"])


def _system(admin, name="triage-bot") -> str:
    r = admin.post("/v1/systems", json={"name": name, "purpose": "Answers pet owners"})
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _save(admin, version=0, **kw):
    return admin.put("/v1/profile", json=dict(COMPANY, expected_version=version, **kw))


def _save_system(admin, system_id, version, **kw):
    return admin.put(f"/v1/systems/{system_id}/profile", json=dict(SYSTEM, expected_version=version, **kw))


# ── an empty profile ───────────────────────────────────────────────────────────

def test_before_the_first_version_every_read_is_an_honest_empty_profile(make_org, login, client):
    org, admin = _org(make_org, login)
    assert admin.get("/v1/profile").json() == {"version": 0, "as_of": None, "company": None, "systems": []}
    assert client.get("/v1/profile", headers=org["auth"]).json() == {"version": 0, "company": None, "systems": []}
    history = admin.get("/v1/profile/history").json()
    assert history == {"versions": [], "chain": {"ok": True, "first_broken_version": None, "versions": 0},
                       "next_before": None}


# ── saving ─────────────────────────────────────────────────────────────────────

def test_a_saved_company_part_is_version_one_with_its_hashes(make_org, login):
    org, admin = _org(make_org, login)
    r = _save(admin)
    assert r.status_code == 200, r.text
    assert r.json()["version"] == 1 and r.json()["changed"] is True
    company = admin.get("/v1/profile").json()["company"]
    assert company["rules"] == ["HIPAA", "GDPR", "NIST_AI_RMF"], "codes come back in the list's order"
    assert company["industry_other"] == "Veterinary chains" and company["version"] == 1
    assert company["saved_by"] == org["admin_email"] and company["saved_at"]
    (v,) = admin.get("/v1/profile/history").json()["versions"]
    assert v["prev_hash"] == "0" * 64 and len(v["version_hash"]) == 64 and v["recipe"] == 1
    assert v["scope"] == "company" and v["system_id"] is None and v["actor_email"] == org["admin_email"]


def test_a_stale_expected_version_is_refused_and_writes_nothing(make_org, login):
    _org_, admin = _org(make_org, login)
    assert _save(admin).status_code == 200
    r = _save(admin, version=0, industry="legal", industry_other=None)
    assert r.status_code == 409 and r.json()["detail"]["code"] == "profile_changed", r.text
    assert r.json()["detail"]["version"] == 1
    assert admin.get("/v1/profile").json()["company"]["industry"] == "other"


def test_saving_the_same_answers_again_makes_no_version(make_org, login):
    org, admin = _org(make_org, login)
    assert _save(admin).status_code == 200
    r = _save(admin, version=1)
    assert r.status_code == 200 and r.json() == {"version": 1, "changed": False}, r.text
    assert len(admin.get("/v1/profile/history").json()["versions"]) == 1
    with engine.connect() as conn:
        n = conn.execute(text("SELECT count(*) FROM account_actions WHERE org_id = :o AND action = 'profile.update'"),
                         {"o": org["org_id"]}).scalar()
    assert n == 1


def test_each_version_writes_an_account_action_with_no_answer_in_it(make_org, login):
    org, admin = _org(make_org, login)
    sid = _system(admin)
    assert _save(admin).status_code == 200
    assert _save_system(admin, sid, 1).status_code == 200
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT target, detail FROM account_actions WHERE org_id = :o "
                                 "AND action = 'profile.update' ORDER BY created_at"), {"o": org["org_id"]}).all()
    assert [(t, d) for t, d in rows] == [("company", {"version": 1, "scope": "company"}),
                                         (sid, {"version": 2, "scope": "system"})]
    dumped = json.dumps([list(r) for r in rows])
    assert not any(t in dumped for t in OTHER_TEXT) and "HIPAA" not in dumped


def test_a_system_part_is_saved_against_its_system(make_org, login):
    _org_, admin = _org(make_org, login)
    sid = _system(admin)
    r = _save_system(admin, sid, 0)
    assert r.status_code == 200 and r.json()["version"] == 1, r.text
    (system,) = admin.get("/v1/profile").json()["systems"]
    assert system["system_id"] == sid and system["data_kinds"] == ["names", "health_records", "faces"]
    assert system["eu_ai_act_level"] == "high_risk" and system["use_other"] == "Pet triage helper"


def test_a_retired_system_part_is_refused(make_org, login):
    _org_, admin = _org(make_org, login)
    sid = _system(admin)
    assert admin.post(f"/v1/systems/{sid}/retire").status_code == 200
    r = _save_system(admin, sid, 0)
    assert r.status_code == 409, r.text
    assert admin.get("/v1/profile").json()["version"] == 0


def test_an_unknown_or_foreign_system_is_not_found(make_org, login):
    _org_, admin = _org(make_org, login)
    other, other_admin = _org(make_org, login)
    foreign = _system(other_admin, "their-bot")
    assert _save_system(admin, foreign, 0).status_code == 404
    assert _save_system(admin, str(uuid.uuid4()), 0).status_code == 404


@pytest.mark.parametrize("change", [
    {"industry": "farming", "industry_other": None},
    {"rules": ["SOX"]},
    {"regions": ["anywhere", "us"]},
    {"regions_other": ["x" * 81]},
    {"rules_other": ["a", "b", "c", "d", "e", "f"]},
    {"rules_other": ["line\nbreak"]},
    {"industry": "legal"},
    {"surprise": "field"},
])
def test_a_company_part_outside_the_bounds_is_refused(make_org, login, change):
    _org_, admin = _org(make_org, login)
    assert _save(admin, **change).status_code == 422
    assert admin.get("/v1/profile").json()["version"] == 0


def test_a_system_part_outside_the_bounds_is_refused(make_org, login):
    _org_, admin = _org(make_org, login)
    sid = _system(admin)
    for change in ({"data_kinds": ["no_personal_data", "names"]}, {"eu_ai_act_level": "prohibited"},
                   {"use": "mind_reading", "use_other": None}):
        assert _save_system(admin, sid, 0, **change).status_code == 422, change


# ── the SDK key's read: codes only (M3) ────────────────────────────────────────

def test_the_key_read_carries_codes_only(make_org, login, client):
    org, admin = _org(make_org, login)
    sid = _system(admin)
    _save(admin)
    _save_system(admin, sid, 1)
    body = client.get("/v1/profile", headers=org["auth"]).json()
    assert body == {"version": 2,
                    "company": {"industry": "other", "rules": ["HIPAA", "GDPR", "NIST_AI_RMF"],
                                "regions": ["eu_eea", "uae"]},
                    "systems": [{"system_id": sid, "use": "other", "data_kinds": ["names", "health_records", "faces"],
                                 "eu_ai_act_level": "high_risk"}]}
    raw = json.dumps(body)
    assert "@" not in raw and not any(t in raw for t in OTHER_TEXT)
    session = json.dumps(admin.get("/v1/profile").json())
    assert all(t in session for t in OTHER_TEXT), "the session read is the whole profile"


def test_the_key_reads_the_current_profile_only(make_org, client):
    org = make_org(access="demo")
    assert client.get("/v1/profile?at=2026-11-01T00:00:00Z", headers=org["auth"]).status_code == 422
    assert client.get("/v1/profile/history", headers=org["auth"]).status_code == 401


# ── the profile as it stood ────────────────────────────────────────────────────

def test_the_profile_as_it_stood_on_a_date(make_org, login):
    org, admin = _org(make_org, login)
    _save(admin)
    _save(admin, version=1, industry="legal", industry_other=None)
    first = datetime(2026, 11, 1, tzinfo=timezone.utc)
    stamps = {v["version"]: v["created_at"] for v in admin.get("/v1/profile/history").json()["versions"]}
    old = admin.get("/v1/profile", params={"at": (first - timedelta(days=1)).isoformat()}).json()
    assert old == {"version": 0, "as_of": "2026-10-31T00:00:00.000000+00:00", "company": None, "systems": []}
    between = datetime.fromisoformat(stamps[1]) + (datetime.fromisoformat(stamps[2])
                                                   - datetime.fromisoformat(stamps[1])) / 2
    mid = admin.get("/v1/profile", params={"at": between.isoformat()}).json()
    assert mid["version"] == 1 and mid["company"]["industry"] == "other", mid
    now = admin.get("/v1/profile", params={"at": datetime.now(timezone.utc).isoformat()}).json()
    assert now["company"]["industry"] == "legal" and now["version"] == 2


# ── the history and its check ──────────────────────────────────────────────────

def _three_versions(admin):
    _save(admin)
    _save(admin, version=1, industry="legal", industry_other=None)
    _save(admin, version=2, industry="education", industry_other=None)


def test_the_history_lists_newest_first_and_its_chain_recomputes(make_org, login):
    _org_, admin = _org(make_org, login)
    _three_versions(admin)
    h = admin.get("/v1/profile/history").json()
    assert [v["version"] for v in h["versions"]] == [3, 2, 1]
    assert h["chain"] == {"ok": True, "first_broken_version": None, "versions": 3}
    assert h["versions"][0]["prev_hash"] == h["versions"][1]["version_hash"]
    page = admin.get("/v1/profile/history", params={"limit": 2}).json()
    assert [v["version"] for v in page["versions"]] == [3, 2] and page["next_before"] == 2
    rest = admin.get("/v1/profile/history", params={"limit": 2, "before": 2}).json()
    assert [v["version"] for v in rest["versions"]] == [1] and rest["next_before"] is None


def test_a_changed_version_is_found(make_org, login):
    org, admin = _org(make_org, login)
    _three_versions(admin)
    with engine.begin() as conn:
        conn.execute(text("UPDATE profile_versions SET body = jsonb_set(body, '{industry}', '\"retail\"') "
                          "WHERE org_id = :o AND version = 2"), {"o": org["org_id"]})
    chain = admin.get("/v1/profile/history").json()["chain"]
    assert chain == {"ok": False, "first_broken_version": 2, "versions": 3}


def test_a_deleted_version_is_found(make_org, login):
    org, admin = _org(make_org, login)
    _three_versions(admin)
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM profile_versions WHERE org_id = :o AND version = 2"), {"o": org["org_id"]})
    assert admin.get("/v1/profile/history").json()["chain"]["first_broken_version"] == 2


def test_a_deleted_last_version_is_found_by_the_account_trail(make_org, login):
    org, admin = _org(make_org, login)
    _three_versions(admin)
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM profile_versions WHERE org_id = :o AND version = 3"), {"o": org["org_id"]})
    chain = admin.get("/v1/profile/history").json()["chain"]
    assert chain == {"ok": False, "first_broken_version": 3, "versions": 2}


# ── isolation ──────────────────────────────────────────────────────────────────

def test_another_workspace_reads_only_its_own_profile(make_org, login, client):
    a, admin_a = _org(make_org, login)
    b, admin_b = _org(make_org, login)
    _save(admin_a)
    assert admin_b.get("/v1/profile").json()["version"] == 0
    assert admin_b.get("/v1/profile/history").json()["versions"] == []
    assert client.get("/v1/profile", headers=b["auth"]).json()["company"] is None
    assert _save(admin_b).json()["version"] == 1, "b's numbering is its own"


# ── a locked workspace, staff, the export ──────────────────────────────────────

def test_a_locked_workspace_reads_its_profile_and_cannot_change_it(make_org, login):
    org = make_org()
    admin = login(org["admin_email"], org["admin_password"])
    assert admin.get("/v1/profile").status_code == 200
    assert admin.get("/v1/profile/history").status_code == 200
    assert _save(admin).status_code == 402


def test_staff_read_the_profile_and_cannot_write_it(make_org, login, make_staff, staff_login):
    org, admin = _org(make_org, login)
    _three_versions(admin)
    viewer = make_staff(role="viewer")
    staff = staff_login(viewer["email"], viewer["password"])
    r = staff.get(f"/admin/v1/organizations/{org['org_id']}/profile")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["profile"]["company"]["industry"] == "education" and body["profile"]["version"] == 3
    assert body["chain"] == {"ok": True, "first_broken_version": None, "versions": 3}
    assert [v["version"] for v in body["versions"]] == [3, 2, 1]
    assert staff.put(f"/admin/v1/organizations/{org['org_id']}/profile", json={}).status_code in (404, 405)
    assert staff.get(f"/admin/v1/organizations/{uuid.uuid4()}/profile").status_code == 404


def test_the_account_export_carries_every_version_and_the_right(make_org, login):
    org, admin = _org(make_org, login)
    _three_versions(admin)
    bundle = admin.get("/v1/account/export").json()
    assert "profile_versions" in bundle["export_scope"]["included_tables"]
    versions = bundle["profile_versions"]
    assert [v["version"] for v in versions] == [1, 2, 3]
    assert set(versions[0]) == {"version", "scope", "system_id", "body", "actor_email", "created_at", "prev_hash",
                                "version_hash", "recipe"}
    assert versions[0]["body"]["industry_other"] == "Veterinary chains"
    assert {u["email"]: u["profile_editor"] for u in bundle["users"]} == {org["admin_email"]: False}


# ── the pop-up's offer (M4): its rule is the server's ─────────────────────────

def _offer(client) -> dict:
    return client.get("/v1/onboarding").json()["profile_prompt"]


def test_the_offer_goes_to_an_editor_once_and_never_to_a_viewer(make_org, add_user, login):
    org, admin = _org(make_org, login)
    add_user(org["org_id"], "viewer@test.dev", "viewerpass123")
    viewer = login("viewer@test.dev", "viewerpass123")
    assert _offer(admin) == {"offer": True, "state": None}
    assert _offer(viewer) == {"offer": False, "state": None}
    r = admin.put("/v1/onboarding", json={"profile_prompt": "skipped"})
    assert r.status_code == 200 and r.json()["profile_prompt"] == {"offer": False, "state": "skipped"}
    assert _offer(admin) == {"offer": False, "state": "skipped"}


def test_a_saved_company_part_ends_the_offer_for_every_editor(make_org, add_user, login):
    org, admin = _org(make_org, login)
    add_user(org["org_id"], "admin2@test.dev", "admin2pass123", role="admin")
    second = login("admin2@test.dev", "admin2pass123")
    assert _offer(second)["offer"] is True
    _save(admin)
    assert _offer(second) == {"offer": False, "state": None}


def test_a_granted_member_is_offered_and_a_saved_state_is_kept(make_org, add_user, login):
    org, admin = _org(make_org, login)
    add_user(org["org_id"], "member@test.dev", "memberpass123")
    member = login("member@test.dev", "memberpass123")
    uid = {u["email"]: u["id"] for u in admin.get("/v1/auth/users").json()}["member@test.dev"]
    assert _offer(member)["offer"] is False
    admin.post(f"/v1/auth/users/{uid}/profile-editor", json={"editor": True})
    assert _offer(member)["offer"] is True
    assert member.put("/v1/onboarding", json={"profile_prompt": "saved"}).status_code == 200
    assert _offer(member) == {"offer": False, "state": "saved"}


def test_the_offer_state_takes_only_its_two_words(make_org, login):
    _org_, admin = _org(make_org, login)
    assert admin.put("/v1/onboarding", json={"profile_prompt": "later"}).status_code == 422
    body = admin.get("/v1/onboarding").json()
    assert {"steps", "done", "total", "complete", "dismissed", "tutorial"} <= set(body), "the old keys stay"
