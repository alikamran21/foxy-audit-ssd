"""Hard purge of soft-deleted workspaces — vault register #23 (and #24, the worker's
avatar mount that this is the first code to use).

`POST /v1/account/delete` and the staff offboard set `organizations.deleted_at`
and keep every row, reversibly, and until this nothing ever finished the job:
the photo on disk that #23 was filed about survived exactly as every other
personal field did. Owner decision 2026-09-21: 30 days after `deleted_at`,
`usage.purge_deleted_workspaces` removes every row in every org_id-keyed table
(the model registry's census — the same one test_account_export_scope walks, so
a new table cannot be missed), the organizations row, and each user's avatar
PNG, one transaction per workspace, on every run_once pass.

⚠ THE TWO TESTS THAT MATTER MOST ARE THE ONES ABOUT WHAT SURVIVES:

  · a workspace 29 days into its window is not touched, and clearing deleted_at
    gives its admin a working login again — the soft delete stays reversible;
  · the staff audit trail that recorded the offboarding keeps `target_org_id`
    (it is hashed into the admin chain) and the chain still verifies over it —
    migration 0078 dropped that column's FK precisely so a retention purge could
    never read as tampering.

⚠ THE AVATAR DIRECTORY GATES THE WHOLE PURGE. The worker reaches /data/avatars
only through the compose mount (#24); if it cannot see the directory the purge
refuses and logs an ERROR rather than deleting the rows and orphaning the file.

⚠ FOUR CENSUS TABLES ARE KEPT, BY NAME AND WITH A REASON (`WORKSPACE_PURGE_KEEPS`,
the #252 shape): the three financial-record tables the RoPA's B4 holds under a
legal obligation, and the redemption row that stops the same email redeeming
the same offer twice. `test_every_org_scoped_table_is_purged_or_named_kept`
refuses a third state, and prints the derived census so the RoPA can quote a
number nobody hand-counted.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import pathlib
import uuid

import pytest
from sqlalchemy import text

from app import usage
from app.admin_audit import record_admin_action
from app.admin_chain import verify_admin_chain
from app.config import get_settings
from app.db import Base, SessionLocal, engine
from app.models import (AuditEvent, EvaluationCampaign, EvaluationRedemption, HumanReview,
                        Invoice, MarketingLead, PaymentEvent, StaffUser, StripeEvent)


def _org_tables() -> list[str]:
    return sorted(t.name for t in Base.metadata.tables.values() if "org_id" in t.columns)


def _kept_tables() -> list[str]:
    return sorted(usage.WORKSPACE_PURGE_KEEPS)


def _rows_keyed_to(oid) -> dict[str, int]:
    """Row count per org-scoped table, only the non-zero ones."""
    with engine.begin() as conn:
        counts = {t: conn.execute(text(f'SELECT count(*) FROM "{t}" WHERE org_id = :o'),
                                  {"o": oid}).scalar() for t in _org_tables()}
    return {t: n for t, n in counts.items() if n}


def _org_row(oid):
    with engine.begin() as conn:
        return conn.execute(text("SELECT deleted_at FROM organizations WHERE id = :o"),
                            {"o": oid}).first()


def _set_deleted(oid, days_ago: int) -> None:
    # Boundary rows sit 2h either side of the cutoff, as in test_session_retention:
    # CI pins Postgres to America/Los_Angeles and the DST week moves the cutoff.
    with engine.begin() as conn:
        conn.execute(text("UPDATE organizations SET deleted_at = now() - "
                          "make_interval(days => :d, hours => 2) WHERE id = :o"),
                     {"d": days_ago, "o": oid})


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _populate(org, login) -> tuple[uuid.UUID, uuid.UUID, pathlib.Path]:
    """A workspace with rows in as many org-scoped tables as a test can reach
    cheaply: a login (login_events, user_sessions, known_devices,
    verification_codes, account_actions), one ledger row through the real
    ingest route (audit_logs, org_sequences), a grading event and an escalation
    hanging off it (audit_events, human_reviews — the two FK children of
    audit_logs, so the delete order is exercised), one row in each of the four
    KEPT tables (an invoice, a Stripe event, a Paddle event, a redemption), and
    the avatar PNG on disk. Returns (org_id, admin user_id, avatar path)."""
    oid = uuid.UUID(org["org_id"])
    client = login(org["admin_email"], org["admin_password"])
    body = {"prompt_hash": _h("p"), "response_hash": _h("r"),
            "token_count": 7, "policy_tag": "chat"}
    assert client.post("/v1/logs/batch", headers=org["auth"], json=[body]).status_code == 202
    db = SessionLocal()
    try:
        uid = db.execute(text("SELECT id FROM users WHERE org_id = :o"), {"o": oid}).scalar_one()
        log_id = db.execute(text("SELECT id FROM audit_logs WHERE org_id = :o"),
                            {"o": oid}).scalar_one()
        db.add(AuditEvent(org_id=oid, audit_log_id=log_id, event_type="verdict",
                          payload={"seeded": True}, event_hash=_h("ev")))
        db.add(HumanReview(org_id=oid, audit_log_id=log_id, reason="seeded escalation"))
        tag = uuid.uuid4().hex[:10]
        db.add(Invoice(org_id=oid, status="paid", amount_cents=1900))
        db.add(StripeEvent(org_id=oid, stripe_event_id=f"evt_purge_{tag}", type="invoice.paid",
                           payload={"id": f"evt_purge_{tag}"}, status="processed"))
        db.add(PaymentEvent(org_id=oid, provider="paddle", provider_event_id=f"pev_purge_{tag}",
                            type="transaction.completed", payload={"event_id": f"pev_purge_{tag}"},
                            status="processed"))
        db.add(EvaluationRedemption(org_id=oid, offer_id=f"offer-{tag}",
                                    email_hash=_h(org["admin_email"]), credits_granted=10,
                                    expires_at=dt.datetime.now(dt.timezone.utc)))
        avatar = pathlib.Path(get_settings().avatar_dir) / f"{uid}.png"
        avatar.parent.mkdir(parents=True, exist_ok=True)
        avatar.write_bytes(b"\x89PNG\r\n\x1a\n-test-bytes")
        db.execute(text("UPDATE users SET avatar_path = :p WHERE id = :u"),
                   {"p": str(avatar), "u": uid})
        db.commit()
    finally:
        db.close()
    return oid, uid, avatar


def _purge(days: int = 30) -> int:
    db = SessionLocal()
    try:
        return usage.purge_deleted_workspaces(db, days)
    finally:
        db.close()


# ── 1 · the number ───────────────────────────────────────────────────────────

def test_the_window_is_thirty_days():
    """privacy.html §9 promises a 30-day reversal window; the purge waits it out."""
    assert get_settings().workspaces_purge_days == 30


# ── 2 · 31 days: gone, rows and file ──────────────────────────────────────────

def test_a_workspace_deleted_31_days_ago_is_purged_rows_and_file(make_org, login):
    org = make_org(access="demo")
    oid, uid, avatar = _populate(org, login)
    before = _rows_keyed_to(oid)
    for t in ("users", "audit_logs", "audit_events", "human_reviews", "login_events",
              "user_sessions", "known_devices", "account_actions", "api_keys",
              *_kept_tables()):
        assert before.get(t), f"the fixture did not reach {t}: {before}"
    assert avatar.exists()
    _set_deleted(oid, 31)

    assert _purge() == 1

    assert _org_row(oid) is None, "the organizations row itself must go"
    after = _rows_keyed_to(oid)
    assert set(after) == set(_kept_tables()), (
        f"rows keyed to the purged workspace remain outside the kept list: "
        f"{sorted(set(after) - set(_kept_tables()))}; kept tables emptied: "
        f"{sorted(set(_kept_tables()) - set(after))}")
    assert {t: before[t] for t in _kept_tables()} == after, "a kept row was touched"
    assert not avatar.exists(), "the avatar PNG survived the purge — #23's own sentence"


def test_every_org_scoped_table_is_purged_or_named_kept():
    """THE guard, in the #252 / #250 shape: `purge_deleted_workspaces` derives its
    list from the model registry — every table with an org_id column, the census
    test_account_export_scope walks — minus `WORKSPACE_PURGE_KEEPS`, whose every
    entry must be a real census table with a stated reason. A table added with
    an org_id tomorrow is purged the day it lands unless somebody writes down
    why it is kept. The derived numbers are PRINTED so the RoPA quotes them
    rather than a hand count (the first cut of this branch wrote 27; it is 25)."""
    census = set(_org_tables())
    kept = usage.WORKSPACE_PURGE_KEEPS
    assert len(census) >= 23, census
    assert set(kept) <= census, f"kept-list names a table with no org_id: {sorted(set(kept) - census)}"
    assert all(isinstance(r, str) and len(r) > 20 for r in kept.values()), "a kept table needs a reason"
    purged = census - set(kept)
    print(f"WORKSPACE PURGE CENSUS: {len(census)} org_id tables = "
          f"{len(purged)} purged + {len(kept)} kept ({', '.join(sorted(kept))})")
    # No model may still declare an FK onto organizations from a kept table or
    # from outside the census — the purge could not delete the org row past it.
    blocking = {(t.name, c.name) for t in Base.metadata.tables.values() for c in t.columns
                for fk in c.foreign_keys
                if fk.column.table.name == "organizations"
                and ("org_id" not in t.columns or t.name in kept)}
    assert blocking == set(), f"a kept or outside table still references organizations: {sorted(blocking)}"
    with engine.begin() as conn:
        live_fks = {r[0] for r in conn.execute(text(
            "SELECT conrelid::regclass::text FROM pg_constraint WHERE contype = 'f' "
            "AND confrelid = 'organizations'::regclass"))}
    assert live_fks.isdisjoint(kept) and live_fks.isdisjoint({"admin_actions", "marketing_leads"}), (
        f"0078 did not run: {sorted(live_fks)}")
    # traffic_events is range-partitioned; its month partitions inherit the FK
    # under their own names and are emptied through the parent's DELETE.
    partitions = {f for f in live_fks if f.startswith("traffic_events_")}
    assert "traffic_events" in purged and (live_fks - partitions) <= purged, (
        f"an FK onto organizations from a table the purge does not empty: "
        f"{sorted(live_fks - partitions - purged)}")


# ── 3 · 29 days: untouched, and restorable ───────────────────────────────────

def test_the_purge_removes_what_a_stopped_avatar_upload_left(make_org, login):
    """L17 rework 1, code review · an avatar upload writes `<user>.<uuid>.png.tmp` and moves it into place; a process
    stopped between the two leaves that file, the user's photo, under a name no later upload overwrites. The purge
    removes it with the PNG, and the old shared name `<user>.png.tmp` too."""
    org = make_org(access="demo")
    oid, uid, avatar = _populate(org, login)
    strays = [avatar.parent / f"{uid}.{'a' * 32}.png.tmp", avatar.parent / f"{uid}.png.tmp"]
    for stray in strays:
        stray.write_bytes(b"a photo")
    _set_deleted(oid, 31)
    try:
        assert _purge() == 1
        assert sorted(avatar.parent.glob(f"{uid}*")) == [], "a file holding the user's photo survived the purge"
    finally:
        for stray in strays:
            stray.unlink(missing_ok=True)


def test_a_workspace_deleted_29_days_ago_is_intact_and_restorable(make_org, login):
    org = make_org(access="demo")
    oid, uid, avatar = _populate(org, login)
    before = _rows_keyed_to(oid)
    _set_deleted(oid, 29)
    assert _org_row(oid)[0] is not None

    assert _purge() == 0

    assert _org_row(oid) is not None
    assert _rows_keyed_to(oid) == before, "inside the window nothing may change"
    assert avatar.exists()
    # Restorable: the soft delete is undone by clearing the one column, and the
    # admin can sign in again.
    with engine.begin() as conn:
        conn.execute(text("UPDATE organizations SET deleted_at = NULL WHERE id = :o"), {"o": oid})
    c = login(org["admin_email"], org["admin_password"], with_step_up=False)
    assert c.get("/v1/auth/me").status_code == 200


def test_a_live_workspace_is_never_touched_whatever_its_age(make_org, login):
    org = make_org(access="demo")
    oid, uid, avatar = _populate(org, login)
    with engine.begin() as conn:
        conn.execute(text("UPDATE organizations SET created_at = now() - interval '400 days' "
                          "WHERE id = :o"), {"o": oid})
    before = _rows_keyed_to(oid)
    assert _purge() == 0
    assert _rows_keyed_to(oid) == before and avatar.exists()


# ── 4 · the boundary is 30 days to within two hours ──────────────────────────

def test_the_window_is_thirty_days_to_within_two_hours(make_org, login):
    a = make_org(access="demo")
    b = make_org(access="demo")
    oid_a, _, _ = _populate(a, login)
    oid_b, _, _ = _populate(b, login)
    with engine.begin() as conn:
        conn.execute(text("UPDATE organizations SET deleted_at = now() - interval '30 days 2 hours' "
                          "WHERE id = :o"), {"o": oid_a})
        conn.execute(text("UPDATE organizations SET deleted_at = now() - interval '29 days 22 hours' "
                          "WHERE id = :o"), {"o": oid_b})
    assert _purge() == 1
    assert _org_row(oid_a) is None and _org_row(oid_b) is not None


# ── 5 · one transaction per workspace ────────────────────────────────────────

def test_a_failure_mid_purge_leaves_that_workspace_whole(make_org, login, monkeypatch):
    """Condition (1) of the merge: the deletes, the org row and the PNGs go in
    ONE transaction per workspace. A failure after some tables are already
    deleted must roll all of it back — never a half-purged workspace, which
    could neither be restored nor finished by hand."""
    org = make_org(access="demo")
    oid, uid, avatar = _populate(org, login)
    before = _rows_keyed_to(oid)
    _set_deleted(oid, 31)

    real_unlink = pathlib.Path.unlink

    def boom(self, *a, **k):
        if self.name == f"{uid}.png":
            raise OSError("volume vanished mid-purge")
        return real_unlink(self, *a, **k)
    monkeypatch.setattr(pathlib.Path, "unlink", boom)

    # L54 rework 1, R5: a failed workspace makes the run raise once the others are done, so `_step` records it.
    with pytest.raises(usage.WorkspacePurgeFailed):
        _purge()
    assert _org_row(oid) is not None
    assert _rows_keyed_to(oid) == before, "a failed purge must leave every row in place"
    assert avatar.exists()

    monkeypatch.undo()
    assert _purge() == 1                   # and the next pass finishes the job
    assert set(_rows_keyed_to(oid)) == set(_kept_tables()) and not avatar.exists()


def test_one_bad_workspace_does_not_stop_the_others(make_org, login, monkeypatch):
    bad = make_org(access="demo")
    good = make_org(access="demo")
    oid_bad, uid_bad, _ = _populate(bad, login)
    oid_good, _, avatar_good = _populate(good, login)
    _set_deleted(oid_bad, 31)
    _set_deleted(oid_good, 31)
    real_unlink = pathlib.Path.unlink

    def boom(self, *a, **k):
        if self.name == f"{uid_bad}.png":
            raise OSError("one broken file")
        return real_unlink(self, *a, **k)
    monkeypatch.setattr(pathlib.Path, "unlink", boom)

    # L54 rework 1, R5: the good one is purged, THEN the run raises with the count and names no workspace.
    with pytest.raises(usage.WorkspacePurgeFailed) as failed:
        _purge()
    assert _org_row(oid_bad) is not None and _org_row(oid_good) is None
    assert not avatar_good.exists()
    assert "1 of 2" in str(failed.value) and str(oid_bad) not in str(failed.value), failed.value
    db = SessionLocal()
    try:
        usage._step(db, "deleted workspaces purge", lambda: usage.purge_deleted_workspaces(db, 30))
    finally:
        db.close()
    with engine.connect() as conn:
        marker = conn.execute(text("SELECT value FROM platform_config WHERE key = :k"),
                              {"k": usage.STEP_MARKER_PREFIX + usage.step_slug("deleted workspaces purge")}).scalar()
    assert marker["failed_at"] and marker["error"] == "WorkspacePurgeFailed" and "ok_at" not in marker, marker


# ── 6 · #24 — the avatar mount is what the purge runs through ────────────────

def test_the_purge_refuses_when_the_avatar_directory_is_not_visible(make_org, login, tmp_path):
    """A worker without the foxy_avatars mount would delete the rows and leave the
    PNG on disk forever — the orphan #23 was filed about, with nothing left to
    retry. Refusing loudly is the failure that gets the mount fixed."""
    org = make_org(access="demo")
    oid, uid, avatar = _populate(org, login)
    _set_deleted(oid, 31)
    missing = tmp_path / "not-mounted"
    db = SessionLocal()
    try:
        # L54 · #667 · it raises, so `_step` records a failed run and Live proof's `retention` check sees it.
        with pytest.raises(usage.WorkspacePurgeRefused) as refused:
            usage.purge_deleted_workspaces(db, 30, avatar_dir=str(missing))
    finally:
        db.close()
    assert _org_row(oid) is not None and _rows_keyed_to(oid) != {}
    assert avatar.exists()
    assert "foxy_avatars" in str(refused.value) and "nothing purged" in str(refused.value), str(refused.value)


def test_the_worker_service_mounts_the_avatar_volume_in_every_compose_file():
    """#24 · the mount that was 'unused' is now load-bearing: the purge runs in
    foxy-worker and unlinks through it."""
    import yaml
    root = pathlib.Path(__file__).resolve().parents[3]
    for name in ("deploy/docker-compose.prod.yml", "deploy/docker-compose.dev2.yml",
                 "backend/docker-compose.yml"):
        doc = yaml.safe_load((root / name).read_text(encoding="utf-8"))
        vols = doc["services"]["foxy-worker"].get("volumes") or []
        assert any(str(v).endswith(":/data/avatars") for v in vols), (name, vols)
        raw = (root / name).read_text(encoding="utf-8")
        assert "purge_deleted_workspaces" in raw, f"{name}: the mount's comment must say what uses it"


# ── 7 · run_once wires it, at the configured window ─────────────────────────

def test_run_once_purges_deleted_workspaces(monkeypatch):
    called = {}
    monkeypatch.setattr(usage, "purge_deleted_workspaces",
                        lambda db, days, **k: called.setdefault("days", days) or 0)
    for name in ("rollup_recent", "maintain_partitions", "purge_admin_actions",
                 "purge_login_events", "purge_dead_user_sessions", "purge_staff_sessions",
                 "purge_known_devices", "alert_on_grading_failures"):
        monkeypatch.setattr(usage, name, lambda *a, **k: 0)
    db = SessionLocal()
    try:
        usage.run_once(db, get_settings())
    finally:
        db.close()
    assert called == {"days": 30}


# ── 8 · what survives, on purpose ────────────────────────────────────────────

def test_the_staff_trail_that_offboarded_the_workspace_survives_and_still_verifies(
        make_org, login, make_staff):
    """Condition (2): admin_actions rows targeting the purged org keep
    target_org_id — it is an input of compute_admin_chain_hash — and the chain
    verifies over them afterwards."""
    org = make_org(access="demo")
    oid, _, _ = _populate(org, login)
    staff = make_staff()
    db = SessionLocal()
    try:
        s = db.get(StaffUser, uuid.UUID(staff["id"]))
        record_admin_action(db, s, "org.offboard", target_org_id=oid,
                            target_type="organization", target_id=str(oid),
                            detail={"keys_revoked": 1})
        db.commit()
        record_admin_action(db, s, "test.after", detail={"i": 1})
        db.commit()
        assert verify_admin_chain(db)["ok"] is True
    finally:
        db.close()
    _set_deleted(oid, 31)
    assert _purge() == 1

    with engine.begin() as conn:
        kept = conn.execute(text("SELECT count(*) FROM admin_actions WHERE target_org_id = :o"),
                            {"o": oid}).scalar()
    assert kept == 1, "the staff trail must outlive its subject, pointer intact"
    db = SessionLocal()
    try:
        assert verify_admin_chain(db)["ok"] is True, "a retention purge must not read as tampering"
    finally:
        db.close()


def test_the_lead_that_became_the_workspace_survives_and_is_reported_as_purged(
        make_org, login, make_staff, staff_login):
    """Condition (3): marketing_leads.converted_org_id dangles after the purge; the
    console's reader tolerates it and says so (`converted_org_purged`) rather than
    rendering a blank name as if the lead had never converted."""
    org = make_org(access="demo")
    oid, _, _ = _populate(org, login)
    lead_email = f"lead-{uuid.uuid4().hex[:8]}@example.test"
    db = SessionLocal()
    try:
        db.add(MarketingLead(email=lead_email, status="converted", converted_org_id=oid))
        db.commit()
    finally:
        db.close()
    staff = make_staff()
    c = staff_login(staff["email"], staff["password"])

    def _lead():
        r = c.get("/admin/v1/leads")
        assert r.status_code == 200, r.text
        return next(l for l in r.json()["buckets"]["converted"] if l["email"] == lead_email)

    live = _lead()
    assert live["converted_org_name"] == org["name"] and live["converted_org_purged"] is False

    _set_deleted(oid, 31)
    assert _purge() == 1
    with engine.begin() as conn:
        assert conn.execute(text("SELECT converted_org_id FROM marketing_leads WHERE email = :e"),
                            {"e": lead_email}).scalar() == oid
    gone = _lead()
    assert gone["converted_org_id"] == str(oid)
    assert gone["converted_org_name"] is None
    assert gone["converted_org_purged"] is True

# ── 9 · what is KEPT, on purpose — the review's findings 1 and 2 ──────────────

def test_a_purged_workspaces_redemption_still_blocks_a_second_redeem(make_org, login):
    """Finding 2: deleting `evaluation_redemptions` with the workspace would
    re-arm the offer for the same email 30 days after every deletion. The row is
    kept; `_claim_database_campaign` finds it and refuses."""
    from fastapi import HTTPException
    from app.routers import billing
    org = make_org(access="demo")
    oid, _, _ = _populate(org, login)
    code = "PURGE-" + uuid.uuid4().hex[:8]
    offer_id = "offer-purge-" + uuid.uuid4().hex[:6]
    db = SessionLocal()
    try:
        db.add(EvaluationCampaign(offer_id=offer_id, label="purge test", status="active",
                                  code_hash=billing._offer_code_hash(code), credits=10,
                                  duration_days=7, max_redemptions=5))
        # one redemption per org, ever (uq_evaluation_redemption_org): point the
        # fixture's row at this campaign with the real peppered email hash
        db.execute(text("UPDATE evaluation_redemptions SET offer_id = :f, email_hash = :h "
                        "WHERE org_id = :o"),
                   {"f": offer_id, "h": billing._offer_email_hash(org["admin_email"]), "o": oid})
        db.commit()
    finally:
        db.close()
    _set_deleted(oid, 31)
    assert _purge() == 1
    with engine.begin() as conn:
        assert conn.execute(text("SELECT count(*) FROM evaluation_redemptions WHERE org_id = :o "
                                 "AND offer_id = :f"), {"o": oid, "f": offer_id}).scalar() == 1
    db = SessionLocal()
    try:
        try:
            billing._claim_database_campaign(db, org["admin_email"], code)
        except HTTPException as exc:
            assert exc.status_code == 422 and "unavailable" in exc.detail
        else:
            raise AssertionError("the same email redeemed the same offer again after the purge")
        # a different email is still served: the campaign is alive, only the row blocks
        claim = billing._claim_database_campaign(db, "someone-else@example.test", code)
        assert claim and claim["offer_id"] == offer_id
        db.rollback()
    finally:
        db.close()


def test_the_kept_financial_rows_are_not_scrubbed(make_org, login):
    """Finding 1: the invoice, the Stripe event and the Paddle event are kept
    exactly as written — no placeholder scrubbing — keyed by an org id that no
    longer resolves."""
    org = make_org(access="demo")
    oid, _, _ = _populate(org, login)
    q_inv = text("SELECT amount_cents, status FROM invoices WHERE org_id = :o")
    q_sev = text("SELECT stripe_event_id, payload FROM stripe_events WHERE org_id = :o")
    q_pev = text("SELECT provider_event_id, payload FROM payment_events WHERE org_id = :o")
    with engine.begin() as conn:
        inv = conn.execute(q_inv, {"o": oid}).all()
        sev = conn.execute(q_sev, {"o": oid}).all()
        pev = conn.execute(q_pev, {"o": oid}).all()
    _set_deleted(oid, 31)
    assert _purge() == 1
    with engine.begin() as conn:
        assert conn.execute(q_inv, {"o": oid}).all() == inv == [(1900, "paid")]
        assert conn.execute(q_sev, {"o": oid}).all() == sev and sev
        assert conn.execute(q_pev, {"o": oid}).all() == pev and pev
        assert conn.execute(text("SELECT count(*) FROM organizations WHERE id = :o"),
                            {"o": oid}).scalar() == 0


def test_the_revenue_breakdown_still_counts_a_purged_workspaces_invoice(
        make_org, login, make_staff, staff_login):
    """`admin_billing`'s per-plan breakdown joined organizations INNER, so a kept
    invoice fell out of it while the monthly total (no join) still counted the
    money — two numbers on one page that disagree after every purge. Outer
    now: it files under "none"."""
    org = make_org(access="demo")
    oid, _, _ = _populate(org, login)
    _set_deleted(oid, 31)
    assert _purge() == 1
    staff = make_staff()
    c = staff_login(staff["email"], staff["password"])
    r = c.get("/admin/v1/revenue")
    assert r.status_code == 200, r.text
    body = r.json()
    this_month = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m")
    plans = next((m["plans"] for m in body["by_plan_monthly"] if m["month"] == this_month), {})
    total = next((m["cents"] for m in body["monthly"] if m["month"] == this_month), 0)
    assert plans.get("none", 0) >= 1900, (plans, total)
    assert sum(plans.values()) == total, "the breakdown and the total disagree"


# ── 10 · a webhook for a workspace that no longer exists keeps no payload ────

def test_a_stripe_webhook_for_a_purged_workspace_stores_no_payload(client, monkeypatch, make_org, login):
    """Finding 3: the soft delete never cancels at the processor, so renewals
    keep arriving after the purge, resolve to org_not_found, and were committed
    `processed` with the full payload (name, email, address) on a row with
    org_id NULL — unreachable by any census. Now: ids, type and the mark."""
    from test_stripe_webhook import _signed_header
    secret = "test-webhook-secret"
    monkeypatch.setattr(get_settings(), "stripe_webhook_secret", secret)
    org = make_org(access="demo")
    oid, _, _ = _populate(org, login)
    customer = "cus_purged_" + uuid.uuid4().hex[:8]
    with engine.begin() as conn:
        conn.execute(text("UPDATE organizations SET stripe_customer_id = :c WHERE id = :o"),
                     {"c": customer, "o": oid})
    _set_deleted(oid, 31)
    assert _purge() == 1
    event_id = "evt_orphan_" + uuid.uuid4().hex[:10]
    payload = json.dumps({"id": event_id, "object": "event", "type": "customer.subscription.updated",
                          "data": {"object": {"id": "sub_x", "customer": customer, "status": "active",
                                              "customer_email": "purged.person@example.test",
                                              "customer_name": "Purged Person",
                                              "customer_address": {"line1": "1 Gone St"}}}})
    r = client.post("/v1/webhooks/stripe", content=payload,
                    headers={"stripe-signature": _signed_header(payload, secret),
                             "content-type": "application/json"})
    assert r.status_code == 200 and r.json()["status"] == "org_not_found", r.text
    with engine.begin() as conn:
        row = conn.execute(text("SELECT status, org_id, payload FROM stripe_events "
                                "WHERE stripe_event_id = :e"), {"e": event_id}).one()
    assert row[0] == "processed" and row[1] is None
    assert row[2] == {"id": event_id, "type": "customer.subscription.updated",
                      "org_not_found": True, "customer": customer}, row[2]
    assert "purged.person" not in json.dumps(row[2]) and "Gone St" not in json.dumps(row[2])


def test_a_paddle_webhook_for_an_unknown_workspace_stores_no_payload(client, monkeypatch):
    from test_paddle import _configure, _envelope, _post, _sub
    _configure(monkeypatch)
    event_id = "evt_paddle_orphan_" + uuid.uuid4().hex[:8]
    data = _sub(None, "active", customer="ctm_nobody_" + uuid.uuid4().hex[:6])
    data["customer"] = {"email": "purged.person@example.test", "name": "Purged Person"}
    r = _post(client, _envelope("subscription.updated", data, event_id=event_id))
    assert r.status_code == 200 and r.json()["status"] == "org_not_found", r.text
    with engine.begin() as conn:
        row = conn.execute(text("SELECT status, org_id, payload FROM payment_events "
                                "WHERE provider_event_id = :e"), {"e": event_id}).one()
    assert row[0] == "processed" and row[1] is None
    assert row[2] == {"id": event_id, "type": "subscription.updated", "org_not_found": True}, row[2]
    assert "purged.person" not in json.dumps(row[2])

