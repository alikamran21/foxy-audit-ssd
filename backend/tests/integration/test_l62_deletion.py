"""L62 · check 13, `deletion`, and the deletion receipts (f5-live-proof.md, section 8.2, 2 and 3; Amendment 10, 4 to 6).

Check 13 counts, per kind of row a purge removes, this workspace's rows older than their period plus 48 hours: any
is `fail`, with the kind, the period, the count and the oldest one's age in days, and no id. A staff audit chain
break that holds staff actions past their time is named (`held_by_staff_chain_break`) and fails the check.

Each purge writes, in the delete's own transaction, one receipt per workspace whose rows it removed: none for zero,
none for rows with no workspace, a staff action's `target_org_id` as its workspace; traffic is counted in the drop's
transaction before the partition goes. Receipts go after 400 days with no receipt of their own. A purged workspace's
members whom the deletion notice reached get one erasure mail after the commit, never retried, and no address is
left in the database. Every row here is seeded with labels, counts and times only.

Rework 1 (Amendment 11): a receipt is one per workspace, kind and UTC day, every pass of the day adding to it (1); an
erasure mail that cannot be built or sent never stops the pass (2); the AI judge counts go after 400 days with a
receipt of their own kind, and check 13 holds them to it (8).

Rework 2 (Amendment 12): the checkpoints' age is the oldest dropped checkpoint's, the grace still running from the
newest lineage's start (3); the erasure mail's facts are read in a savepoint, so a read that fails sends no mail and
never stops the erasure (4).
"""

from __future__ import annotations

import json
import pathlib
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app import usage
from app.config import get_settings
from app.db import SessionLocal, engine

GRACE = timedelta(hours=48)


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _exec(sql, **params):
    with engine.begin() as conn:
        return conn.execute(text(sql), params)


def _uid(org_id):
    with engine.connect() as conn:
        return conn.execute(text("SELECT id FROM users WHERE org_id = :o LIMIT 1"), {"o": org_id}).scalar_one()


def _check(org_id, now=None, settings=None):
    from app import proof
    db = SessionLocal()
    try:
        out = proof.check_deletion(db, uuid.UUID(str(org_id)), settings or get_settings(), now or _now())
        db.commit()
        return out
    finally:
        db.close()


def _receipts(org_id=None):
    with engine.connect() as conn:
        rows = conn.execute(text("SELECT org_id, kind, removed, period_days FROM deletion_receipts "
                                 + ("WHERE org_id = :o " if org_id else "") + "ORDER BY kind, org_id"),
                            {"o": org_id} if org_id else {}).all()
    return [(str(r[0]), r[1], int(r[2]), r[3]) for r in rows]


def _run(fn, *args):
    db = SessionLocal()
    try:
        return fn(db, *args)
    finally:
        db.close()


# ── the seeds: one row of a kind, `age` old by the column its purge reads ──────────────────────────────────────

def _login(org_id, age):
    _exec("INSERT INTO login_events (id, email, success, attempts, org_id, created_at) "
          "VALUES (:i, 'seed@test.dev', false, 1, :o, :t)", i=uuid.uuid4(), o=org_id, t=_now() - age)


def _dead_session(org_id, age):
    _exec("INSERT INTO user_sessions (id, user_id, org_id, token_hash, created_at, expires_at, revoked_at) "
          "VALUES (:i, :u, :o, :h, :c, :e, :r)", i=uuid.uuid4(), u=_uid(org_id), o=org_id, h=uuid.uuid4().hex,
          c=_now() - age - timedelta(days=1), e=_now() + timedelta(days=30), r=_now() - age)


def _device(org_id, age):
    _exec("INSERT INTO known_devices (id, org_id, user_id, fingerprint, first_seen, last_seen) "
          "VALUES (:i, :o, :u, :f, :t, :t)", i=uuid.uuid4(), o=org_id, u=_uid(org_id), f=uuid.uuid4().hex,
          t=_now() - age)


def _token(org_id, age):
    _exec("INSERT INTO auth_handoff_tokens (id, token_hash, user_id, org_id, expires_at) VALUES (:i, :h, :u, :o, :t)",
          i=uuid.uuid4(), h=uuid.uuid4().hex, u=_uid(org_id), o=org_id, t=_now() - age)


def _result(org_id, age):
    _exec("INSERT INTO proof_checks (id, org_id, check_name, result, ran_at, evidence, evidence_hash) "
          "VALUES (:i, :o, 'keys', 'pass', :t, '{}'::jsonb, :h)", i=uuid.uuid4(), o=org_id, t=_now() - age,
          h="0" * 64)


_STAFF = {}


def _staff_action(org_id, age):
    if "id" not in _STAFF or not _exec("SELECT 1 FROM staff_users WHERE id = :s", s=_STAFF["id"]).first():
        _STAFF["id"] = uuid.uuid4()
        _exec("INSERT INTO staff_users (id, email, password_hash) VALUES (:s, :e, 'x')", s=_STAFF["id"],
              e=f"seed-{_STAFF['id'].hex[:8]}@foxy.audit")
    _exec("INSERT INTO admin_actions (id, staff_user_id, action, target_org_id, created_at) "
          "VALUES (:i, :s, 'org.note', :o, :t)", i=uuid.uuid4(), s=_STAFF["id"], o=org_id, t=_now() - age)


S = get_settings()
KINDS = [
    ("login_events", _login, S.login_events_retention_days),
    ("dead_sessions", _dead_session, S.user_sessions_dead_retention_days),
    ("known_devices", _device, S.known_devices_retention_days),
    ("handoff_tokens", _token, S.handoff_tokens_retention_days),
    ("proof_results", _result, usage.PROOF_CHECKS_KEEP_DAYS),
    ("staff_actions", _staff_action, S.admin_actions_retention_days),
]


# ── check 13 ─────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("kind,seed,days", KINDS, ids=[k[0] for k in KINDS])
def test_a_row_past_its_period_and_the_grace_fails_the_check(make_org, kind, seed, days):
    org = make_org(access="demo")
    seed(org["org_id"], timedelta(days=days) + GRACE - timedelta(hours=1))      # still inside the grace
    out = _check(org["org_id"])
    assert out.result == "pass" and out.evidence["kinds"][kind]["past_time"] == 0, out
    seed(org["org_id"], timedelta(days=days) + GRACE + timedelta(days=3))
    out = _check(org["org_id"])
    assert out.result == "fail", out
    assert out.evidence["kinds"][kind] == {"period_days": days, "past_time": 1,
                                           "oldest_age_days": days + 5}, out.evidence["kinds"][kind]


def test_another_workspaces_rows_and_rows_with_no_workspace_are_not_counted(make_org):
    a, b = make_org(access="demo"), make_org(access="demo")
    _login(b["org_id"], timedelta(days=90))
    _exec("INSERT INTO login_events (id, email, success, attempts, org_id, created_at) "
          "VALUES (:i, 'nobody@test.dev', false, 1, NULL, :t)", i=uuid.uuid4(), t=_now() - timedelta(days=90))
    assert _check(a["org_id"]).result == "pass"


def _lineage(org_id, began, n):
    lineage = uuid.uuid4()
    for k in range(n):
        _exec("INSERT INTO chain_checkpoints (id, org_id, lineage_id, seq, chain_hash, method, from_seq, "
              "rows_recomputed, genesis_at, made_at) VALUES (:i, :o, :l, :s, :h, :m, 0, 1, :g, :t)",
              i=uuid.uuid4(), o=org_id, l=lineage, s=k + 1, h="a" * 64, m="genesis" if k == 0 else "checkpoint",
              g=began, t=began + timedelta(minutes=k))


def test_checkpoints_outside_the_kept_lineages_are_past_their_time_48_hours_after_the_newest_began(make_org):
    org = make_org(access="demo")
    now = _now()
    _lineage(org["org_id"], now - timedelta(days=20), 3)
    _lineage(org["org_id"], now - timedelta(days=10), 2)
    _lineage(org["org_id"], now - timedelta(hours=40), 1)
    out = _check(org["org_id"], now)
    assert out.result == "pass" and out.evidence["kinds"]["checkpoints"]["past_time"] == 0, out
    out = _check(org["org_id"], now + timedelta(hours=10))
    assert out.result == "fail", out
    # rework 2 (Amendment 12, 3) · the age is the oldest dropped checkpoint's (20 days 10 hours), not the newest
    # lineage's start (50 hours)
    assert out.evidence["kinds"]["checkpoints"] == {"period_days": None, "kept_lineages": 2, "past_time": 3,
                                                    "oldest_age_days": 20}, out.evidence


def test_the_checkpoint_age_is_the_oldest_dropped_checkpoints_not_the_newest_lineages_start(make_org):
    """Rework 2, 3: a lineage dropped 200 days ago and a newest lineage begun 3 days ago. The grace runs from the
    newest lineage's start; the age the page shows ("the oldest N days old") is the oldest dropped checkpoint's."""
    org = make_org(access="demo")
    now = _now()
    _lineage(org["org_id"], now - timedelta(days=200), 2)
    _lineage(org["org_id"], now - timedelta(days=50), 1)
    _lineage(org["org_id"], now - timedelta(days=3), 1)
    out = _check(org["org_id"], now)
    assert out.result == "fail", out
    assert out.evidence["kinds"]["checkpoints"] == {"period_days": None, "kept_lineages": 2, "past_time": 2,
                                                    "oldest_age_days": 200}, out.evidence


def test_a_staff_chain_break_that_holds_staff_actions_is_named_and_fails(make_org):
    org = make_org(access="demo")
    _staff_action(org["org_id"], timedelta(days=400))
    _exec("INSERT INTO platform_config (key, value) VALUES (:k, CAST(:v AS jsonb)) "
          "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
          k=usage.ADMIN_CHAIN_BREAK_MARKER, v=json.dumps("12:abc"))
    out = _check(org["org_id"])
    assert out.result == "fail" and out.evidence["held_by_staff_chain_break"] is True, out
    assert out.evidence["kinds"]["staff_actions"]["past_time"] == 1


def test_the_evidence_holds_no_id_and_no_address(make_org):
    from app.proof import canonical_json
    org = make_org(access="demo")
    for _kind, seed, days in KINDS:
        seed(org["org_id"], timedelta(days=days + 10))
    out = _check(org["org_id"])
    blob = canonical_json(out.evidence)
    assert out.result == "fail"
    assert org["org_id"] not in blob and "@" not in blob and str(_uid(org["org_id"])) not in blob, blob


# ── traffic, while tracking is on ────────────────────────────────────────────────────────────────────────────────

OLD = "traffic_events_2020_01"


@pytest.fixture
def old_partition():
    _exec(f'DROP TABLE IF EXISTS "{OLD}"')
    _exec(f'CREATE TABLE "{OLD}" PARTITION OF traffic_events '
          "FOR VALUES FROM ('2020-01-01 00:00:00+00') TO ('2020-02-01 00:00:00+00')")
    yield OLD
    _exec(f'DROP TABLE IF EXISTS "{OLD}"')


def _hit(org_id, at=datetime(2020, 1, 15, tzinfo=timezone.utc)):
    _exec("INSERT INTO traffic_events (id, site, path, method, status_code, org_id, created_at) "
          "VALUES (:i, 'app', '/seed', 'GET', 200, :o, :t)", i=uuid.uuid4(), o=org_id, t=at)


def test_traffic_rows_in_a_partition_past_its_time_fail_the_check_only_while_tracking_is_on(make_org, old_partition):
    org = make_org(access="demo")
    _hit(org["org_id"])
    _hit(org["org_id"])
    on = _check(org["org_id"], settings=S.model_copy(update={"traffic_tracking_enabled": True}))
    assert on.result == "fail" and on.evidence["kinds"]["traffic_events"]["past_time"] == 2, on
    off = _check(org["org_id"], settings=S.model_copy(update={"traffic_tracking_enabled": False}))
    assert "traffic_events" not in off.evidence["kinds"] and off.evidence["traffic_tracking"] is False, off
    assert off.result == "pass"


def test_a_dropped_partition_leaves_a_receipt_per_workspace_counted_before_the_drop(make_org, old_partition):
    a, b = make_org(access="demo"), make_org(access="demo")
    for _ in range(3):
        _hit(a["org_id"])
    _hit(b["org_id"])
    _hit(None)
    _run(lambda db: usage.maintain_partitions(db, retention_days=90))
    assert _exec("SELECT to_regclass(:n)", n=OLD).scalar() is None, "the partition was not dropped"
    assert sorted(_receipts()) == sorted([(a["org_id"], "traffic_events", 3, 90),
                                          (b["org_id"], "traffic_events", 1, 90)]), _receipts()


# ── the receipts each purge writes ───────────────────────────────────────────────────────────────────────────────

PURGES = {
    "login_events": lambda db: usage.purge_login_events(db, S.login_events_retention_days),
    "dead_sessions": lambda db: usage.purge_dead_user_sessions(db, S.user_sessions_dead_retention_days),
    "known_devices": lambda db: usage.purge_known_devices(db, S.known_devices_retention_days),
    "handoff_tokens": lambda db: usage.purge_handoff_tokens(db, S.handoff_tokens_retention_days),
    "proof_results": lambda db: usage.purge_proof_checks(db, usage.PROOF_CHECKS_KEEP_DAYS),
    "staff_actions": lambda db: usage.purge_admin_actions(db, S.admin_actions_retention_days),
}


@pytest.mark.parametrize("kind,seed,days", KINDS, ids=[k[0] for k in KINDS])
def test_each_purge_leaves_one_receipt_per_workspace_it_removed_rows_of(make_org, kind, seed, days):
    a, b, idle = make_org(access="demo"), make_org(access="demo"), make_org(access="demo")
    for _ in range(2):
        seed(a["org_id"], timedelta(days=days + 1))
    seed(b["org_id"], timedelta(days=days + 1))
    seed(idle["org_id"], timedelta(days=days) - timedelta(hours=6))                     # inside its period: kept
    removed = _run(PURGES[kind])
    assert removed == 3, removed
    assert sorted(_receipts()) == sorted([(a["org_id"], kind, 2, days), (b["org_id"], kind, 1, days)]), _receipts()
    assert _run(PURGES[kind]) == 0 and len(_receipts()) == 2, "a run that removed nothing left a receipt"


def test_rows_with_no_workspace_are_removed_and_leave_no_receipt():
    _exec("INSERT INTO login_events (id, email, success, attempts, org_id, created_at) "
          "VALUES (:i, 'nobody@test.dev', false, 1, NULL, :t)", i=uuid.uuid4(), t=_now() - timedelta(days=90))
    assert _run(PURGES["login_events"]) == 1 and _receipts() == []


def test_a_staff_action_on_a_workspace_already_gone_leaves_no_receipt(make_org):
    org = make_org(access="demo")
    _staff_action(org["org_id"], timedelta(days=400))
    gone = uuid.uuid4()
    _exec("INSERT INTO admin_actions (id, staff_user_id, action, target_org_id, created_at) "
          "VALUES (:i, :s, 'org.note', :o, :t)", i=uuid.uuid4(), s=_STAFF["id"], o=gone, t=_now() - timedelta(days=400))
    assert _run(PURGES["staff_actions"]) == 2
    assert _receipts() == [(org["org_id"], "staff_actions", 1, S.admin_actions_retention_days)]


def test_checkpoints_outside_the_kept_lineages_leave_a_receipt_with_no_period(make_org):
    org = make_org(access="demo")
    now = _now()
    _lineage(org["org_id"], now - timedelta(days=20), 3)
    _lineage(org["org_id"], now - timedelta(days=10), 2)
    _lineage(org["org_id"], now - timedelta(days=1), 1)
    assert _run(PURGES["proof_results"]) == 3
    assert _receipts() == [(org["org_id"], "checkpoints", 3, None)]


def test_receipts_go_after_400_days_and_leave_no_receipt_of_their_own(make_org):
    org = make_org(access="demo")
    _exec("INSERT INTO deletion_receipts (org_id, kind, day, removed, period_days, cutoff, purged_at) "
          "VALUES (:o, 'login_events', :d, 4, 30, :c, :t)", o=org["org_id"], c=_now() - timedelta(days=431),
          t=_now() - timedelta(days=401), d=(_now() - timedelta(days=401)).date())
    _exec("INSERT INTO deletion_receipts (org_id, kind, day, removed, period_days, cutoff, purged_at) "
          "VALUES (:o, 'login_events', :d, 2, 30, :c, :t)", o=org["org_id"], c=_now() - timedelta(days=60),
          t=_now() - timedelta(days=30), d=(_now() - timedelta(days=30)).date())
    assert _run(PURGES["proof_results"]) == 1
    assert _receipts() == [(org["org_id"], "login_events", 2, 30)]


def test_the_purge_removes_the_same_rows_it_removed_before(make_org):
    """The counting form wraps the purge's own DELETE: what is left is exactly what the plain predicate leaves."""
    org = make_org(access="demo")
    for days in (5, 29, 31, 45, 400):
        _login(org["org_id"], timedelta(days=days))
    _exec("INSERT INTO login_events (id, email, success, attempts, org_id, created_at) "
          "VALUES (:i, 'nobody@test.dev', false, 1, NULL, :t)", i=uuid.uuid4(), t=_now() - timedelta(days=31))
    expected = _exec("SELECT count(*) FROM login_events WHERE created_at < now() - make_interval(days => 30)").scalar()
    assert _run(PURGES["login_events"]) == expected == 4
    assert _exec("SELECT count(*) FROM login_events").scalar() == 2



# ── Rework 1, 1 · one receipt per workspace, kind and UTC day ───────────────────────────────────────────────────────

def _receipt_rows(org_id):
    with engine.connect() as conn:
        return conn.execute(text("SELECT kind, day, removed, period_days, purged_at FROM deletion_receipts "
                                 "WHERE org_id = :o ORDER BY day, kind"), {"o": org_id}).all()


def _utc_today():
    with engine.connect() as conn:
        return conn.execute(text("SELECT CAST(now() AT TIME ZONE 'UTC' AS date)")).scalar()


def test_two_passes_on_one_day_leave_one_receipt_holding_the_sum(make_org):
    org = make_org(access="demo")
    days = S.login_events_retention_days
    for _ in range(3):
        _login(org["org_id"], timedelta(days=days + 1))
    assert _run(PURGES["login_events"]) == 3
    (first,) = _receipt_rows(org["org_id"])
    for _ in range(2):
        _login(org["org_id"], timedelta(days=days + 2))
    assert _run(PURGES["login_events"]) == 2
    rows = _receipt_rows(org["org_id"])
    assert [(r.kind, r.day, int(r.removed), r.period_days) for r in rows] == [
        ("login_events", _utc_today(), 5, days)], rows
    assert rows[0].purged_at > first.purged_at, "the receipt kept the first pass's time, not the newest"


def test_a_pass_on_the_next_day_leaves_a_second_receipt(make_org):
    org = make_org(access="demo")
    days = S.login_events_retention_days
    for _ in range(3):
        _login(org["org_id"], timedelta(days=days + 1))
    assert _run(PURGES["login_events"]) == 3
    # the first pass as it stands the next day: its receipt is yesterday's
    _exec("UPDATE deletion_receipts SET day = day - 1 WHERE org_id = :o", o=org["org_id"])
    for _ in range(4):
        _login(org["org_id"], timedelta(days=days + 1))
    assert _run(PURGES["login_events"]) == 4
    today = _utc_today()
    assert [(r.kind, r.day, int(r.removed)) for r in _receipt_rows(org["org_id"])] == [
        ("login_events", today - timedelta(days=1), 3), ("login_events", today, 4)]


@pytest.fixture
def two_old_partitions(old_partition):
    second = "traffic_events_2020_02"
    _exec(f'DROP TABLE IF EXISTS "{second}"')
    _exec(f'CREATE TABLE "{second}" PARTITION OF traffic_events '
          "FOR VALUES FROM ('2020-02-01 00:00:00+00') TO ('2020-03-01 00:00:00+00')")
    yield (old_partition, second)
    _exec(f'DROP TABLE IF EXISTS "{second}"')


def test_two_partitions_dropped_on_one_day_leave_one_traffic_receipt(make_org, two_old_partitions):
    org = make_org(access="demo")
    for _ in range(3):
        _hit(org["org_id"])
    for _ in range(2):
        _hit(org["org_id"], datetime(2020, 2, 10, tzinfo=timezone.utc))
    _run(lambda db: usage.maintain_partitions(db, retention_days=90))
    assert [(r.kind, r.day, int(r.removed), r.period_days) for r in _receipt_rows(org["org_id"])] == [
        ("traffic_events", _utc_today(), 5, 90)]


# ── Rework 1, 8 · the AI judge counts are kept 400 days ──────────────────────────────────────────────────────────

def _judge_day(org_id, day):
    _exec("INSERT INTO judge_payload_daily (org_id, day, handed) VALUES (:o, :d, 3)", o=org_id, d=day)


def test_judge_counts_go_after_400_days_with_one_receipt(make_org):
    org = make_org(access="demo")
    today = _utc_today()
    _judge_day(org["org_id"], today - timedelta(days=401))
    _judge_day(org["org_id"], today - timedelta(days=399))
    assert _run(PURGES["proof_results"]) == 1
    left = _exec("SELECT day FROM judge_payload_daily WHERE org_id = :o", o=org["org_id"]).scalars().all()
    assert left == [today - timedelta(days=399)], left
    assert _receipts(org["org_id"]) == [(org["org_id"], "judge_payload_counts", 1, usage.PROOF_CHECKS_KEEP_DAYS)]


def test_check_13_fails_on_judge_counts_kept_past_400_days_and_the_grace(make_org):
    org = make_org(access="demo")
    today = _utc_today()
    _judge_day(org["org_id"], today - timedelta(days=401))           # due to the purge, still inside the grace
    out = _check(org["org_id"])
    assert out.result == "pass" and out.evidence["kinds"]["judge_payload_counts"]["past_time"] == 0, out
    _judge_day(org["org_id"], today - timedelta(days=403))
    out = _check(org["org_id"])
    assert out.result == "fail", out
    assert out.evidence["kinds"]["judge_payload_counts"] == {
        "period_days": usage.PROOF_CHECKS_KEEP_DAYS, "past_time": 1, "oldest_age_days": 403}, out.evidence

# ── the whole-workspace purge's erasure mail ─────────────────────────────────────────────────────────────────────

def _deleted_workspace(make_org, *, notified: bool, invoice: bool = False):
    org = make_org(access="demo")
    oid = org["org_id"]
    uid = _uid(oid)
    other = uuid.uuid4()
    _exec("INSERT INTO users (id, org_id, email, password_hash) VALUES (:i, :o, :e, 'x')", i=other, o=oid,
          e=f"quiet-{other.hex[:8]}@test.dev")
    # The other member was emailed about something else, and the deletion's own marker row names no member: neither
    # makes anyone a recipient of the erasure mail.
    _exec("INSERT INTO notifications (id, org_id, user_id, kind, title, level, target_type) "
          "VALUES (:i, :o, :u, 'breach_alert', 'breach', 'critical', 'email')", i=uuid.uuid4(), o=oid, u=other)
    _exec("INSERT INTO notifications (id, org_id, user_id, kind, title, level, target_type) "
          "VALUES (:i, :o, NULL, 'workspace_deleted', 'deleted', 'warning', 'email_sent')", i=uuid.uuid4(), o=oid)
    if notified:
        _exec("INSERT INTO notifications (id, org_id, user_id, kind, title, level, target_type) "
              "VALUES (:i, :o, :u, 'workspace_deleted', 'deleted', 'warning', 'email')", i=uuid.uuid4(), o=oid, u=uid)
    if invoice:
        _exec("INSERT INTO invoices (org_id, status, amount_cents) VALUES (:o, 'paid', 1900)", o=oid)
    _exec("UPDATE organizations SET deleted_at = :t WHERE id = :o", t=_now() - timedelta(days=31), o=oid)
    pathlib.Path(S.avatar_dir).mkdir(parents=True, exist_ok=True)
    return org


def _spy(monkeypatch, *, ok=True):
    sent = []

    def send_email(*, to, subject, html, text=None, **k):
        gone = _exec("SELECT count(*) FROM organizations WHERE deleted_at IS NOT NULL").scalar()
        sent.append({"to": to, "subject": subject, "text": text, "workspaces_left": gone})
        return ok

    monkeypatch.setattr(usage.email, "send_email", send_email)
    return sent


def test_the_members_the_notice_reached_are_told_once_after_the_commit(make_org, monkeypatch):
    org = _deleted_workspace(make_org, notified=True, invoice=True)
    sent = _spy(monkeypatch)
    assert _run(lambda db: usage.purge_deleted_workspaces(db, 30)) == 1
    assert [m["to"] for m in sent] == [org["admin_email"]], sent
    (mail,) = sent
    assert mail["workspaces_left"] == 0, "the mail was sent before the purge committed"
    assert org["name"] in mail["subject"] and "erased" in mail["subject"]
    assert "Invoices" in mail["text"] and "legal obligation" in mail["text"], mail["text"]
    assert "RoPA" not in mail["text"]


def test_a_workspace_whose_notice_reached_nobody_sends_no_erasure_mail(make_org, monkeypatch):
    _deleted_workspace(make_org, notified=False)
    sent = _spy(monkeypatch)
    assert _run(lambda db: usage.purge_deleted_workspaces(db, 30)) == 1
    assert sent == []


def test_a_failed_erasure_mail_is_counted_never_retried_and_leaves_no_address(make_org, monkeypatch, caplog):
    org = _deleted_workspace(make_org, notified=True)
    sent = _spy(monkeypatch, ok=False)
    import logging
    with caplog.at_level(logging.INFO):
        assert _run(lambda db: usage.purge_deleted_workspaces(db, 30)) == 1
        assert _run(lambda db: usage.purge_deleted_workspaces(db, 30)) == 0
    assert len(sent) == 1, sent
    assert "1 not sent (not retried)" in caplog.text and org["admin_email"] not in caplog.text, caplog.text
    # no member's address anywhere in the database
    with engine.connect() as conn:
        tables = conn.execute(text("SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                                   "WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')")).scalars().all()
        for t in tables:
            hits = conn.execute(text(f'SELECT count(*) FROM "{t}" x WHERE CAST(x AS text) LIKE :a'),
                                {"a": f"%{org['admin_email']}%"}).scalar()
            assert hits == 0, f"{t} still holds a member's address"


def test_an_erasure_mail_that_cannot_be_built_never_stops_the_pass(make_org, monkeypatch, caplog):
    """Rework 1, 2: the mail runs after the commit in its own try. A builder that raises is logged by its type only
    and counted; the next due workspace is still purged in the same pass, and nothing is raised."""
    from app import user_notifications
    a = _deleted_workspace(make_org, notified=True)
    b = _deleted_workspace(make_org, notified=True)
    sent = _spy(monkeypatch)

    def boom(*args, **kwargs):
        raise RuntimeError("the template text")

    monkeypatch.setattr(user_notifications, "workspace_erased_email", boom)
    import logging
    with caplog.at_level(logging.INFO):
        assert _run(lambda db: usage.purge_deleted_workspaces(db, 30)) == 2
    left = _exec("SELECT count(*) FROM organizations WHERE id IN (:a, :b)", a=a["org_id"], b=b["org_id"]).scalar()
    assert left == 0 and sent == [], (left, sent)
    assert "RuntimeError" in caplog.text and "the template text" not in caplog.text, caplog.text
    assert "2 erasure mail(s) not sent" in caplog.text, caplog.text


def test_a_facts_read_that_fails_never_stops_the_erasure(make_org, monkeypatch, caplog):
    """Rework 2, 4: the mail's facts are read inside the purge's transaction, so they are read in a savepoint. A read
    that fails in the database (the transaction would be aborted without the savepoint) sends no mail, is logged by
    its type only and counted, and the workspace is still purged in the same pass, with no `WorkspacePurgeFailed`.
    The next due workspace's facts read and its mail go on."""
    a = _deleted_workspace(make_org, notified=True)
    b = _deleted_workspace(make_org, notified=True)
    sent = _spy(monkeypatch)
    real = usage._erasure_facts

    def facts(db, oid):
        if str(oid) == str(a["org_id"]):
            db.execute(text("SELECT 1 / 0"))
        return real(db, oid)

    monkeypatch.setattr(usage, "_erasure_facts", facts)
    import logging
    with caplog.at_level(logging.INFO):
        assert _run(lambda db: usage.purge_deleted_workspaces(db, 30)) == 2
    left = _exec("SELECT count(*) FROM organizations WHERE id IN (:a, :b)", a=a["org_id"], b=b["org_id"]).scalar()
    assert left == 0, "a failed facts read stopped the erasure"
    assert [m["to"] for m in sent] == [b["admin_email"]], sent
    assert "DataError" in caplog.text and "division" not in caplog.text.lower(), caplog.text
    assert a["admin_email"] not in caplog.text and "SELECT" not in caplog.text, caplog.text
    assert "1 erasure mail(s) not sent" in caplog.text, caplog.text
