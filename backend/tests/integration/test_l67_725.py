"""L67 · #725 (plans/l67-company-profile-screens.md, D1 and Amendment 1, A1): the four of the five fixes that need the
database. (c) and (a)'s parser are in `tests/test_l66_profile_hermetic.py`.

The trail is tampered with as the database owner (the `engine`, which bypasses RLS), as an insider with write access
could. The export's overlap (b) is forced with a statement hook, never a sleep: the first statement that names
`profile_versions` commits a second save, with its action, before it runs.

MUTATIONS (2026-11-19, each alone in a scratch worktree at `1bc58ee8`, run on this file and the hermetic file; the
failing set was exactly the named tests, nothing else):
- (a) `_named_version` back to `str.isdigit`: the 5,001-digit test here and six of the parser's cases there.
- (b) `export_reads` split into two statements: the snapshot test, (False, 2) again.
- (d) the trail's version read with `->>` and no `jsonb_typeof`: the string test.
- (e) the real id before the body's keys: the decoy test.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime

from sqlalchemy import event, text

from app import account_audit
from app import company_profile as cp
from app.auth import _scope_org
from app.db import SessionLocal, engine

COMPANY = {"industry": "healthcare", "rules": ["HIPAA"], "regions": ["us"]}
BROKEN_AT_2 = {"ok": False, "first_broken_version": 2, "versions": 1}


def _org(make_org, login):
    org = make_org(access="demo")
    return org, login(org["admin_email"], org["admin_password"])


def _save_aside(org_id, expected, industry):
    """A whole save in its own session, as a second request makes it: the version and its action, committed."""
    db = SessionLocal()
    try:
        _scope_org(db, org_id)
        body = cp.clean_company(dict(COMPANY, industry=industry))
        version, _ = cp.save(db, org_id=uuid.UUID(org_id), actor_email="other@test.dev", scope="company",
                             system_id=None, body=body, expected_version=expected)
        account_audit.record_account_action(db, org_id=uuid.UUID(org_id), actor_email="other@test.dev",
                                            action="profile.update", target="company",
                                            detail={"version": version, "scope": "company"})
        db.commit()
        return version
    finally:
        db.close()


def _staff_chain(make_staff, staff_login, org_id):
    viewer = make_staff(role="viewer")
    r = staff_login(viewer["email"], viewer["password"]).get(f"/admin/v1/organizations/{org_id}/profile")
    return r


# ── (a) a tampered trail entry reads as broken, never a 500 ───────────────────

def test_a_trail_entry_naming_a_huge_number_reads_broken_and_never_fails(make_org, login, make_staff, staff_login):
    """A JSON number of 5,001 digits is valid JSON and a valid PostgreSQL numeric, and Python's `int()` refuses its
    text (more than 4,300 digits). It names no version, so the chain is broken at the second entry's place."""
    org, admin = _org(make_org, login)
    assert admin.put("/v1/profile", json=dict(COMPANY, expected_version=0)).status_code == 200
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO account_actions (id, org_id, actor_email, action, target, detail, created_at) "
            "VALUES (gen_random_uuid(), :o, 'x@test.dev', 'profile.update', 'company', "
            "jsonb_build_object('version', CAST(:n AS numeric), 'scope', 'company'), now())"),
            {"o": org["org_id"], "n": "9" * 5001})
    r = admin.get("/v1/profile/history")
    assert r.status_code == 200, r.text
    assert r.json()["chain"] == BROKEN_AT_2
    staff = _staff_chain(make_staff, staff_login, org["org_id"])
    assert staff.status_code == 200, staff.text
    assert staff.json()["chain"] == BROKEN_AT_2


# ── (b) the export reads the versions and the trail in one snapshot ───────────

def test_the_export_reads_the_versions_and_their_trail_in_one_snapshot(make_org, login):
    """A save committing while the export runs is wholly in the file or wholly out of it, so the chain the export
    carries recomputes. Read in two statements, the second save's version came without the action naming it."""
    org, admin = _org(make_org, login)
    assert admin.put("/v1/profile", json=dict(COMPANY, expected_version=0)).status_code == 200
    fired = []

    def between(conn, cursor, statement, params, context, executemany):
        if not fired and "profile_versions" in statement:
            fired.append(None)
            fired[0] = _save_aside(org["org_id"], 1, "legal")
    event.listen(engine, "before_cursor_execute", between)
    try:
        r = admin.get("/v1/account/export")
    finally:
        event.remove(engine, "before_cursor_execute", between)
    assert r.status_code == 200, r.text
    assert fired == [2], "the hook must have committed version 2 inside the export"
    bundle = r.json()
    rows = [dict(v, created_at=datetime.fromisoformat(v["created_at"])) for v in bundle["profile_versions"]]
    named = [a["detail"]["version"] for a in bundle["account_actions"] if a["action"] == "profile.update"]
    assert cp.verify(org["org_id"], rows, named=named) == (True, None), ([v["version"] for v in rows], named)
    assert [v["version"] for v in rows] == [1, 2]
    stamps = [a["created_at"] for a in bundle["account_actions"]]
    assert stamps == sorted(stamps), "the trail keeps its order, oldest first"


# ── (d) the trail's version must be a JSON number ─────────────────────────────

def test_a_trail_version_written_as_a_string_reads_broken(make_org, login, make_staff, staff_login):
    """The service writes the version as a JSON number. A string "1" in its place was read as 1 by `->>`, so the
    database said intact where the recipe (RW13, the hermetic pin) says broken."""
    org, admin = _org(make_org, login)
    assert admin.put("/v1/profile", json=dict(COMPANY, expected_version=0)).status_code == 200
    with engine.begin() as conn:
        n = conn.execute(text(
            "UPDATE account_actions SET detail = CAST(:d AS jsonb) WHERE org_id = :o AND action = 'profile.update'"),
            {"o": org["org_id"], "d": json.dumps({"version": "1", "scope": "company"})}).rowcount
    assert n == 1
    expected = {"ok": False, "first_broken_version": 1, "versions": 1}
    r = admin.get("/v1/profile/history")
    assert r.status_code == 200, r.text
    assert r.json()["chain"] == expected
    staff = _staff_chain(make_staff, staff_login, org["org_id"])
    assert staff.status_code == 200 and staff.json()["chain"] == expected, staff.text


# ── (e) a body's `system_id` key never overrides the real id ──────────────────

def test_a_body_key_named_system_id_never_overrides_the_real_id(make_org, login, make_staff, staff_login):
    """The write path forbids extra keys, so only a direct write can store one; the reads still show the row's own
    id, never the body's."""
    org, admin = _org(make_org, login)
    sid, decoy = str(uuid.uuid4()), "00000000-0000-0000-0000-000000000000"
    with engine.begin() as conn:
        conn.execute(text(
            "INSERT INTO profile_versions (id, org_id, version, scope, system_id, body, actor_email, created_at, "
            "prev_hash, version_hash) VALUES (gen_random_uuid(), :o, 1, 'system', :sid, CAST(:b AS jsonb), "
            "'a@b.co', now(), :p, :p)"),
            {"o": org["org_id"], "sid": sid, "p": "0" * 64,
             "b": json.dumps({"use": "other", "use_other": "Triage", "system_id": decoy})})
    r = admin.get("/v1/profile")
    assert r.status_code == 200, r.text
    assert [s["system_id"] for s in r.json()["systems"]] == [sid]
    staff = _staff_chain(make_staff, staff_login, org["org_id"])
    assert staff.status_code == 200, staff.text
    assert [s["system_id"] for s in staff.json()["profile"]["systems"]] == [sid]
