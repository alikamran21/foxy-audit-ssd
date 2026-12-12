"""P16 — customer notifications center (generated from REAL breach events).

Covers: auth-gating; honest empty state; a real policy breach becomes a notification and the sync is
idempotent (no duplicates); mark-read; read-all; org isolation (RLS).
"""

from __future__ import annotations

import hashlib
from tests.integration.judge_helpers import give_judge_key

_h = lambda s: hashlib.sha256(s.encode()).hexdigest()  # noqa: E731


def _seed_breach(client, org, monkeypatch, tc=90, tag="hipaa", risk=90):
    from app.schemas import Verdict
    rows = [{"prompt_hash": _h(f"np{tc}"), "response_hash": _h(f"nr{tc}"),
             "token_count": tc, "policy_tag": tag}]
    give_judge_key(org["org_id"])       # per-tenant judge: this org brings its own key
    assert client.post("/v1/logs/batch", json=rows, headers=org["auth"]).status_code == 202
    from app import worker as workermod
    monkeypatch.setattr(workermod.gemini, "evaluate",
                        lambda meta, policy_config=None, history=None, api_key=None, model=None:
                        Verdict(policy_breach=True, reason="x", risk_score=risk))
    from app.db import SessionLocal
    db = SessionLocal()
    try:
        for row in workermod._claim_batch(db, 100, 300):
            workermod._grade_one(db, row)
    finally:
        db.close()


def test_notifications_require_auth(client):
    assert client.get("/v1/notifications").status_code == 401
    assert client.post("/v1/notifications/read-all").status_code in (401, 403)


def test_empty_when_no_breaches(make_org, login):
    o = make_org(access="demo")
    d = login(o["admin_email"], o["admin_password"]).get("/v1/notifications").json()
    assert d["unread"] == 0 and d["items"] == []


def test_breach_becomes_notification_idempotent(make_org, login, client, monkeypatch):
    o = make_org(access="demo")
    _seed_breach(client, o, monkeypatch)
    c = login(o["admin_email"], o["admin_password"])
    d = c.get("/v1/notifications").json()
    assert d["unread"] >= 1
    breach = [n for n in d["items"] if n["kind"] == "breach"]
    assert breach and breach[0]["read"] is False and breach[0]["level"] == "critical"
    n1 = len(d["items"])
    assert len(c.get("/v1/notifications").json()["items"]) == n1     # idempotent — no duplicate


def test_mark_read_and_read_all(make_org, login, client, monkeypatch):
    o = make_org(access="demo")
    _seed_breach(client, o, monkeypatch)
    c = login(o["admin_email"], o["admin_password"])
    nid = c.get("/v1/notifications").json()["items"][0]["id"]
    assert c.post(f"/v1/notifications/{nid}/read").status_code == 200
    assert next(n for n in c.get("/v1/notifications").json()["items"] if n["id"] == nid)["read"] is True
    c.post("/v1/notifications/read-all")
    assert c.get("/v1/notifications").json()["unread"] == 0


def test_org_isolation(make_org, login, client, monkeypatch):
    a = make_org(access="demo")
    b = make_org(access="demo")
    _seed_breach(client, a, monkeypatch)
    assert login(b["admin_email"], b["admin_password"]).get("/v1/notifications").json()["items"] == []


def _seed_kind(org_id: str, kind: str, n: int = 1) -> None:
    """Rows the producers in user_notifications.py write, minus the producer:
    what the filter sees is the `kind` column, and that is all this needs."""
    import uuid
    from app.db import SessionLocal
    from app.models import Notification
    db = SessionLocal()
    try:
        for i in range(n):
            db.add(Notification(org_id=uuid.UUID(org_id), kind=kind, level="info",
                                title=f"{kind} {i}", body="", target_type=kind,
                                target_id=f"{kind}-{i}"))
        db.commit()
    finally:
        db.close()


def test_kind_filters_in_sql_and_the_total_is_the_filtered_count(make_org, login, client, monkeypatch):
    """#109 · the dashboard used to filter `kind` in the browser over the twenty
    rows the server had already returned, and fed its pager `items.length`, so
    on a busy workspace a chip read "you have none of these". `kind=` now goes
    over the wire beside `unread_only`, and `total` is the count of what
    matched -- so the pager can reach every page of the filter."""
    o = make_org(access="demo")
    _seed_breach(client, o, monkeypatch)
    _seed_kind(o["org_id"], "digest", n=3)
    _seed_kind(o["org_id"], "key_rotation", n=1)
    c = login(o["admin_email"], o["admin_password"])

    digests = c.get("/v1/notifications?kind=digest").json()
    assert digests["total"] == 3 and {n["kind"] for n in digests["items"]} == {"digest"}
    # the badge count is the org's, not the filter's
    assert digests["unread"] == c.get("/v1/notifications").json()["unread"]

    # a page beyond what fits proves the count is the server's, not the page's
    page2 = c.get("/v1/notifications?kind=digest&limit=2&page=2").json()
    assert page2["total"] == 3 and len(page2["items"]) == 1

    both = c.get("/v1/notifications?kind=breach&unread_only=true").json()
    assert both["total"] >= 1 and all(n["kind"] == "breach" and n["read"] is False
                                      for n in both["items"])
    c.post("/v1/notifications/read-all")
    assert c.get("/v1/notifications?kind=breach&unread_only=true").json()["total"] == 0
    assert c.get("/v1/notifications?kind=breach").json()["total"] >= 1

    none = c.get("/v1/notifications?kind=quota").json()
    assert none["total"] == 0 and none["items"] == []
    assert c.get("/v1/notifications?kind=not%20a%20kind").status_code == 422

