"""P0 admin health and grading recovery coverage."""

from __future__ import annotations

import uuid

from app.db import SessionLocal
from app.models import AdminAction, AuditLog


def _failed_row(org_id: str, seq: int = 1) -> str:
    db = SessionLocal()
    try:
        row = AuditLog(
            org_id=uuid.UUID(org_id), seq=seq,
            prompt_hash="a" * 64, response_hash="b" * 64,
            token_count=12, policy_tag="default",
            prev_hash="0" * 64, chain_hash=f"{seq:064x}",
            grading_status="failed", grading_attempts=3,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return str(row.id)
    finally:
        db.close()


def test_health_requires_staff_and_reports_honest_worker_state(client, make_staff, staff_login):
    assert client.get("/admin/v1/health").status_code == 401
    staff = make_staff(role="viewer")
    console = staff_login(staff["email"], staff["password"])

    response = console.get("/admin/v1/health")

    assert response.status_code == 200
    body = response.json()
    assert body["database"]["status"] == "ok"
    assert body["worker"]["status"] == "missing"
    assert body["circuit_breaker"]["state"] == "unavailable"
    # #483 · the breaker is read from the worker's heartbeat (A4-R6), so an unknown one says the heartbeat is missing
    # or stale, not "process-local and not persisted".
    assert "heartbeat" in body["circuit_breaker"]["detail"], body["circuit_breaker"]


def test_deadletter_is_viewable_but_mutation_requires_operator(
    client, make_org, make_staff, staff_login
):
    org_a = make_org(name="Dead Letter A")
    org_b = make_org(name="Dead Letter B")
    row_a = _failed_row(org_a["org_id"])
    _failed_row(org_b["org_id"])

    viewer = make_staff(role="viewer")
    viewer_console = staff_login(viewer["email"], viewer["password"])
    response = viewer_console.get("/admin/v1/grading/deadletter")
    assert response.status_code == 200
    assert response.json()["total"] == 2
    assert {item["org_name"] for item in response.json()["items"]} == {
        "Dead Letter A", "Dead Letter B"
    }
    scoped = viewer_console.get(
        "/admin/v1/grading/deadletter", params={"org_id": org_a["org_id"]}
    )
    assert scoped.status_code == 200
    assert scoped.json()["total"] == 1
    assert scoped.json()["items"][0]["id"] == row_a

    assert viewer_console.post(
        f"/admin/v1/grading/deadletter/{row_a}/requeue"
    ).status_code == 403


def test_operator_requeue_changes_status_and_writes_admin_action(
    client, make_org, make_staff, staff_login
):
    org = make_org(name="Requeue Org")
    row_id = _failed_row(org["org_id"])
    operator = make_staff(role="operator")
    console = staff_login(operator["email"], operator["password"])

    response = console.post(f"/admin/v1/grading/deadletter/{row_id}/requeue")

    assert response.status_code == 200
    assert response.json() == {"status": "pending", "id": row_id}
    db = SessionLocal()
    try:
        row = db.get(AuditLog, uuid.UUID(row_id))
        action = db.query(AdminAction).filter(
            AdminAction.action == "grading.requeue",
            AdminAction.target_id == row_id,
        ).one()
        assert row.grading_status == "pending"
        assert row.grading_started_at is None
        assert action.target_org_id == uuid.UUID(org["org_id"])
        assert action.detail["grading_attempts"] == 3
    finally:
        db.close()



# ── #77 · the dead-letter queue sorts on the server, where it is paged ──────
def _failed_row_at(org_id: str, seq: int, attempts: int, created_at) -> str:
    db = SessionLocal()
    try:
        row = AuditLog(
            org_id=uuid.UUID(org_id), seq=seq,
            prompt_hash="a" * 64, response_hash="b" * 64,
            token_count=12, policy_tag="default",
            prev_hash="0" * 64, chain_hash=f"{seq:064x}",
            grading_status="failed", grading_attempts=attempts, created_at=created_at,
        )
        db.add(row)
        db.commit()
        return str(row.id)
    finally:
        db.close()


def test_deadletter_sorts_on_each_offered_key_both_ways_and_refuses_the_rest(
        make_staff, staff_login, make_org):
    """The console pages this queue through limit/offset, so a sort has to be
    the server's or it orders one page of a set whose top the reader never
    saw. Three keys, both directions, seq as the tie-break; anything else is
    422 - a page that says "sorted by attempts" over rows ordered some other
    way is the confident wrong answer."""
    from datetime import datetime, timedelta, timezone
    org = make_org()
    now = datetime.now(timezone.utc)
    # seq, attempts, age chosen so that no two keys agree on the order
    _failed_row_at(org["org_id"], 1, 5, now - timedelta(hours=1))
    _failed_row_at(org["org_id"], 2, 1, now - timedelta(hours=3))
    _failed_row_at(org["org_id"], 3, 3, now - timedelta(hours=2))
    staff = make_staff(role="viewer")
    c = staff_login(staff["email"], staff["password"])

    def seqs(**params):
        r = c.get("/admin/v1/grading/deadletter", params={"org_id": org["org_id"], **params})
        assert r.status_code == 200, r.text
        body = r.json()
        assert (body["sort"], body["dir"]) == (params.get("sort", "created"), params.get("dir", "desc"))
        return [i["seq"] for i in body["items"]]

    assert seqs() == [1, 3, 2], "the default is still newest first"
    assert seqs(sort="created", dir="asc") == [2, 3, 1]
    assert seqs(sort="attempts", dir="desc") == [1, 3, 2]
    assert seqs(sort="attempts", dir="asc") == [2, 3, 1]
    assert seqs(sort="seq", dir="asc") == [1, 2, 3] and seqs(sort="seq", dir="desc") == [3, 2, 1]
    # paged: page 2 of size 1 under attempts asc is the middle row, not a re-sorted slice
    r = c.get("/admin/v1/grading/deadletter", params={"org_id": org["org_id"], "sort": "attempts",
                                                       "dir": "asc", "limit": 1, "offset": 1})
    assert [i["seq"] for i in r.json()["items"]] == [3]
    for bad in ({"sort": "org_name"}, {"sort": "created", "dir": "up"}, {"sort": "policy_tag"}):
        assert c.get("/admin/v1/grading/deadletter", params=bad).status_code == 422, bad

def test_deadletter_pages_do_not_duplicate_or_skip_across_orgs_that_share_a_seq(
        make_staff, staff_login, make_org):
    """seq is unique per ORG only. Two orgs whose dead letters tie on every
    key - same attempts, same created_at, the same seqs - paged one row at a
    time: (col, seq) is a tie the planner breaks per query (a bounded top-N
    heapsort for OFFSET k LIMIT 1 orders equal keys differently from a full
    sort), so a page can repeat or skip a row. id is the final key, so the
    forty pages are exactly the forty rows - both directions, on every key."""
    from datetime import datetime, timezone
    a, b = make_org(), make_org()
    at = datetime(2026, 9, 20, 12, 0, tzinfo=timezone.utc)
    ids = set()
    for seq in range(1, 21):
        ids.add(_failed_row_at(a["org_id"], seq, 3, at))
        ids.add(_failed_row_at(b["org_id"], seq, 3, at))
    staff = make_staff(role="viewer")
    c = staff_login(staff["email"], staff["password"])
    for key in ("created", "attempts", "seq"):
        for direction in ("asc", "desc"):
            seen = []
            for n in range(0, 400):
                r = c.get("/admin/v1/grading/deadletter",
                          params={"limit": 1, "offset": n, "sort": key, "dir": direction})
                assert r.status_code == 200, r.text
                items = r.json()["items"]
                if not items:
                    break
                if items[0]["id"] in ids:
                    seen.append(items[0]["id"])
            assert len(seen) == len(set(seen)) == 40, (
                f"{key} {direction}: {len(seen)} pages hit the 40 tied rows, "
                f"{len(seen) - len(set(seen))} duplicated, {40 - len(set(seen))} skipped")
