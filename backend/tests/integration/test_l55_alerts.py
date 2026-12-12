"""L55 · Live proof's customer alerts (f5-live-proof.md, section 6.1, 3 and Amendment 3, 7 and D1).

A workspace check turning red emails the workspace's admins once, and once more when it is green again; no repeat
while it stays red. Only the workspace's own seven checks (`chain`, `anchor`, `local_checks`, `grading`, `capture`,
`keys`, `egress`): the platform's three alert staff only (D1). The turn is found at record time, against the newest earlier
decisive result (`pass` or `fail`) of the same check, and staged in the same transaction as the result: no state of its
own. `not_run` and `not_configured` never move it. One marker per active admin, kind `live_proof` (admin-only in-app),
sent by the tripwire's claim-and-retry sweep made general (D2). Nothing is staged with user notifications off.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app import proof, user_notifications
from app.config import get_settings
from app.db import SessionLocal, engine

KIND = "live_proof"


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


@pytest.fixture(autouse=True)
def _notifications_on(monkeypatch):
    monkeypatch.setattr(get_settings(), "user_notifications_enabled", True)


def _run(monkeypatch, check, result, org_id=None, at=None):
    """One recorded result of `check`, through the pass's own `_run_one`."""
    monkeypatch.setattr(proof, f"check_{check}", lambda *a, **k: proof.Outcome(result, {"n": 1}))
    db = SessionLocal()
    try:
        return proof._run_one(db, check, None if org_id is None else uuid.UUID(str(org_id)), get_settings(),
                              at or _now())
    finally:
        db.close()


def _markers(org_id):
    with engine.connect() as conn:
        return [dict(r._mapping) for r in conn.execute(text(
            "SELECT n.user_id, u.email, n.level, n.title, n.target_type, n.target_id, n.send_tries "
            "FROM notifications n JOIN users u ON u.id = n.user_id WHERE n.org_id = :o AND n.kind = :k "
            "ORDER BY n.created_at, u.email"), {"o": str(org_id), "k": KIND})]


def _org(make_org, add_user):
    org = make_org(access="demo")
    add_user(org["org_id"], "second-admin@test.dev", "pass12345678", role="admin")
    add_user(org["org_id"], "member@test.dev", "pass12345678", role="member")
    add_user(org["org_id"], "gone-admin@test.dev", "pass12345678", role="admin", disabled=True)
    return org


def test_a_check_turning_red_stages_one_marker_per_active_admin(make_org, add_user, monkeypatch):
    org = _org(make_org, add_user)
    _run(monkeypatch, "grading", "fail", org["org_id"])
    rows = _markers(org["org_id"])
    assert sorted(r["email"] for r in rows) == sorted([org["admin_email"], "second-admin@test.dev"]), rows
    for r in rows:
        assert r["level"] == "critical" and r["target_type"] == "email_pending" and r["send_tries"] == 0, r
        assert "grading" in r["target_id"] and "red" in r["target_id"], r
        assert r["title"] == "Live proof: \u201cEvery record was graded\u201d failed", r     # L56 R4: quoted


def test_no_repeat_while_it_stays_red_and_one_more_when_green_again(make_org, add_user, monkeypatch):
    org = _org(make_org, add_user)
    t0 = _now()
    _run(monkeypatch, "grading", "fail", org["org_id"], t0)
    _run(monkeypatch, "grading", "fail", org["org_id"], t0 + timedelta(hours=1))
    _run(monkeypatch, "grading", "not_run", org["org_id"], t0 + timedelta(hours=2))
    _run(monkeypatch, "grading", "fail", org["org_id"], t0 + timedelta(hours=3))
    assert len(_markers(org["org_id"])) == 2
    _run(monkeypatch, "grading", "pass", org["org_id"], t0 + timedelta(hours=4))
    rows = _markers(org["org_id"])
    assert len(rows) == 4 and {r["level"] for r in rows[2:]} == {"info"}, rows
    assert {r["title"] for r in rows[2:]} == {"Live proof: \u201cEvery record was graded\u201d passes again"}, rows
    _run(monkeypatch, "grading", "pass", org["org_id"], t0 + timedelta(hours=5))
    _run(monkeypatch, "grading", "not_configured", org["org_id"], t0 + timedelta(hours=6))
    assert len(_markers(org["org_id"])) == 4


def test_a_first_pass_stages_nothing(make_org, add_user, monkeypatch):
    org = _org(make_org, add_user)
    _run(monkeypatch, "chain", "pass", org["org_id"])
    _run(monkeypatch, "keys", "not_configured", org["org_id"])
    assert _markers(org["org_id"]) == []


@pytest.mark.parametrize("check", proof.PLATFORM_CHECKS)
def test_the_platforms_checks_never_email_a_customer(make_org, add_user, monkeypatch, check):
    """D1 (the owner, 2026-11-09): retention, restore and isolation alert staff only (`proof.alert_failures`)."""
    org = _org(make_org, add_user)
    _run(monkeypatch, check, "fail")
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM notifications WHERE kind = :k"), {"k": KIND}).scalar() == 0
    assert _markers(org["org_id"]) == []


@pytest.mark.parametrize("check", proof.WORKSPACE_CHECKS)
def test_each_of_the_seven_workspace_checks_alerts(make_org, monkeypatch, check):
    org = make_org(access="demo")
    _run(monkeypatch, check, "fail", org["org_id"])
    assert len(_markers(org["org_id"])) == 1


def test_the_alert_is_staged_in_the_results_transaction(make_org, add_user, monkeypatch):
    """A stage that fails leaves the result unrecorded, so the next pass finds the same turn and stages it."""
    org = _org(make_org, add_user)
    real = user_notifications.stage_live_proof_alerts

    def broken(*a, **k):
        raise RuntimeError("the stage failed")

    monkeypatch.setattr(user_notifications, "stage_live_proof_alerts", broken)
    assert _run(monkeypatch, "grading", "fail", org["org_id"]) is None
    with engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM proof_checks WHERE org_id = :o"),
                            {"o": org["org_id"]}).scalar() == 0
    assert _markers(org["org_id"]) == []
    monkeypatch.setattr(user_notifications, "stage_live_proof_alerts", real)
    _run(monkeypatch, "grading", "fail", org["org_id"])
    assert len(_markers(org["org_id"])) == 2


def test_nothing_is_staged_with_user_notifications_off(make_org, add_user, monkeypatch):
    org = _org(make_org, add_user)
    monkeypatch.setattr(get_settings(), "user_notifications_enabled", False)
    assert _run(monkeypatch, "grading", "fail", org["org_id"]).result == "fail"
    assert _markers(org["org_id"]) == []


def test_the_in_app_marker_is_for_admins_only(make_org, add_user, login, monkeypatch):
    org = _org(make_org, add_user)
    _run(monkeypatch, "grading", "fail", org["org_id"])
    admin = login(org["admin_email"], org["admin_password"], with_step_up=False)
    member = login("member@test.dev", "pass12345678", with_step_up=False)
    kinds_admin = [n["kind"] for n in admin.get("/v1/notifications").json()["items"]]
    kinds_member = [n["kind"] for n in member.get("/v1/notifications").json()["items"]]
    assert KIND in kinds_admin and KIND not in kinds_member, (kinds_admin, kinds_member)


# ── the sweep ─────────────────────────────────────────────────────────────────────────────────────────────────────

def _mail(monkeypatch, ok=True):
    sent = []
    monkeypatch.setattr(user_notifications.email_mod, "send_email", lambda **kw: (sent.append(kw), ok)[1])
    return sent


def _sweep(now=None, limit=10):
    db = SessionLocal()
    try:
        return user_notifications.send_live_proof_alerts(db, limit=limit, now=now or datetime.now(timezone.utc))
    finally:
        db.close()


def test_the_sweep_emails_each_admin_once_and_settles_the_marker(make_org, add_user, monkeypatch):
    org = _org(make_org, add_user)
    sent = _mail(monkeypatch)
    _run(monkeypatch, "anchor", "fail", org["org_id"])
    assert _sweep() == 2 and _sweep() == 0
    assert sorted(m["to"] for m in sent) == sorted([org["admin_email"], "second-admin@test.dev"]), sent
    assert {r["target_type"] for r in _markers(org["org_id"])} == {"email_sent"}
    m = sent[0]
    assert "The chain is sealed publicly on time" in m["subject"] and "failed" in m["subject"], m["subject"]
    # L56 R4 · the subject quotes the check's words, as the body does.
    assert m["subject"].startswith("Live proof: \u201cThe chain is sealed publicly on time\u201d failed"), m["subject"]
    assert "Proof" in m["text"] and org["org_id"] not in m["text"] + m["html"], m["text"]


def test_a_failed_send_is_retried_after_its_gap_then_ends_failed(make_org, monkeypatch):
    org = make_org(access="demo")
    sent = _mail(monkeypatch, ok=False)
    _run(monkeypatch, "anchor", "fail", org["org_id"])
    t0 = datetime.now(timezone.utc)
    assert _sweep(now=t0) == 0
    (row,) = _markers(org["org_id"])
    assert row["target_type"] == "email_pending" and row["send_tries"] == 1, row
    assert _sweep(now=t0 + timedelta(seconds=30)) == 0 and len(sent) == 1        # inside the first gap
    now = t0
    for gap in user_notifications.HANDOFF_ALERT_GAPS:
        now = now + gap + timedelta(seconds=1)
        _sweep(now=now)
    (row,) = _markers(org["org_id"])
    assert row["target_type"] == "email_failed" and len(sent) == user_notifications.HANDOFF_ALERT_TRIES, row


def test_the_refused_sign_in_sweep_does_not_send_a_live_proof_marker(make_org, monkeypatch):
    org = make_org(access="demo")
    sent = _mail(monkeypatch)
    _run(monkeypatch, "anchor", "fail", org["org_id"])
    db = SessionLocal()
    try:
        assert user_notifications.send_handoff_refused_alerts(db, limit=10) == 0
    finally:
        db.close()
    assert sent == [] and _markers(org["org_id"])[0]["target_type"] == "email_pending"


def test_the_staff_email_failure_card_counts_and_resends_a_failed_live_proof_marker(
        make_org, make_staff, staff_login, monkeypatch):
    org = make_org(access="demo")
    _run(monkeypatch, "anchor", "fail", org["org_id"])
    with engine.begin() as conn:
        conn.execute(text("UPDATE notifications SET target_type = 'email_failed', send_tries = :t, "
                          "next_send_at = NULL, claimed_at = NULL WHERE kind = :k"),
                     {"t": user_notifications.HANDOFF_ALERT_TRIES, "k": KIND})
    staff = make_staff("operator")
    c = staff_login(staff["email"], staff["password"])
    counts = c.get("/admin/v1/health/email-failures").json()
    assert counts["total"] == 1 and counts["items"][-1]["customer"] == 1, counts
    day = datetime.now(timezone.utc).date().isoformat()
    r = c.post(f"/admin/v1/health/email-failures/resend?day={day}")
    assert r.status_code == 200 and r.json()["customer"] == 1, r.text
    (row,) = _markers(org["org_id"])
    assert row["target_type"] == "email_pending" and row["send_tries"] == user_notifications.HANDOFF_ALERT_TRIES - 1


# ── rework 1 (Amendment 4) ────────────────────────────────────────────────────────────────────────────────────────

def test_r1_the_alert_says_its_time_in_words_in_app_and_in_the_email(make_org, monkeypatch):
    """R1 · "2026-11-09 05:00 UTC", as the share page says it, never the canonical form with a second zone after it;
    `target_id` keeps the canonical form, which the email reads back."""
    org = make_org(access="demo")
    sent = _mail(monkeypatch)
    _run(monkeypatch, "grading", "fail", org["org_id"], datetime(2026, 11, 9, 5, 0, tzinfo=timezone.utc))
    with engine.connect() as conn:
        body, target = conn.execute(text("SELECT body, target_id FROM notifications WHERE org_id = :o AND kind = :k"),
                                    {"o": org["org_id"], "k": KIND}).one()
    assert target == "grading:red:2026-11-09T05:00:00Z", target
    assert "at 2026-11-09 05:00 UTC." in body and "T05:00" not in body, body
    assert _sweep() == 1
    (m,) = sent
    for part in (m["text"], m["html"]):
        assert "2026-11-09 05:00 UTC" in part and "T05:00" not in part and "00Z" not in part, part


def _fail_all_tries():
    with engine.begin() as conn:
        conn.execute(text("UPDATE notifications SET target_type = 'email_failed', send_tries = :t, "
                          "next_send_at = NULL, claimed_at = NULL WHERE kind = :k"),
                     {"t": user_notifications.HANDOFF_ALERT_TRIES, "k": KIND})


def test_r2_the_resend_does_not_restage_a_red_email_the_green_one_replaced(
        make_org, make_staff, staff_login, monkeypatch):
    """R2 · red `email_failed`, green sent, the staff resend: the red one is not sent, so the customer's newest email
    never says failing while Proof says passing. It stays one that did not go."""
    org = make_org(access="demo")
    t0 = _now()
    _run(monkeypatch, "anchor", "fail", org["org_id"], t0)
    _fail_all_tries()
    sent = _mail(monkeypatch)
    _run(monkeypatch, "anchor", "pass", org["org_id"], t0 + timedelta(hours=1))
    assert _sweep() == 1 and "passes again" in sent[0]["subject"], sent
    c = staff_login(make_staff("operator")["email"], "staffpass123")
    r = c.post(f"/admin/v1/health/email-failures/resend?day={datetime.now(timezone.utc).date().isoformat()}")
    assert r.status_code == 200 and r.json()["customer"] == 0, r.text
    live = [m["subject"] for m in sent if m["subject"].startswith("Live proof")]     # the staff sign-in mails too
    assert _sweep() == 0 and len(live) == 1, live
    assert [r["target_type"] for r in _markers(org["org_id"])] == ["email_failed", "email_sent"]


def test_r2_a_red_retry_the_green_one_replaced_is_never_sent(make_org, monkeypatch):
    """R2 · red pending a retry, green staged, the sweep runs: only the green one is sent. The red one ends
    `email_failed` (it did not go), with no new state."""
    org = make_org(access="demo")
    _mail(monkeypatch, ok=False)
    t0 = datetime.now(timezone.utc)
    _run(monkeypatch, "anchor", "fail", org["org_id"])
    assert _sweep(now=t0) == 0
    assert [(r["target_type"], r["send_tries"]) for r in _markers(org["org_id"])] == [("email_pending", 1)]
    sent = _mail(monkeypatch)
    _run(monkeypatch, "anchor", "pass", org["org_id"], _now() + timedelta(hours=1))
    far = t0 + timedelta(hours=6)
    assert _sweep(now=far) == 1 and _sweep(now=far + timedelta(hours=6)) == 0
    assert len(sent) == 1 and "passes again" in sent[0]["subject"], [m["subject"] for m in sent]
    assert [r["target_type"] for r in _markers(org["org_id"])] == ["email_failed", "email_sent"]


def test_r2_a_newer_marker_for_another_check_replaces_nothing(make_org, monkeypatch):
    """R2 · only the same check's newer turn replaces a marker: a red `anchor` retry still goes after a red `chain`."""
    org = make_org(access="demo")
    _mail(monkeypatch, ok=False)
    t0 = datetime.now(timezone.utc)
    _run(monkeypatch, "anchor", "fail", org["org_id"])
    assert _sweep(now=t0) == 0
    sent = _mail(monkeypatch)
    _run(monkeypatch, "chain", "fail", org["org_id"])
    assert _sweep(now=t0 + timedelta(hours=6)) == 2
    assert sorted("chain is sealed" in m["subject"] for m in sent) == [False, True], [m["subject"] for m in sent]
