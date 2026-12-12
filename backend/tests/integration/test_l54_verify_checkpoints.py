"""L54 · `GET /v1/verify` above 50,000 rows: from the newest trusted checkpoint (f5-live-proof.md, Amendment 1, 3 and C).

At or under the bound nothing changes, byte for byte. Above it the request recomputes only the rows after the newest
checkpoint of the workspace's newest lineage from genesis (no more than 8 days old, never retired), when there are no
more than the bound of them, after checking that the stored hash at the checkpoint's seq is still the checkpoint's.
With no such checkpoint the answer is today's skipped answer, byte for byte. Every break names a seq, so the readers
that key on a missing seq (the dashboard's `chainSkipped`, the desktop's `verify_data.chain_skipped`, the staff
verify) never read a checkpoint answer as a skip, and a skip never as a break. `verify_chain` keeps its two positional
arguments and its three-tuple (the restore drill and the cutover scripts unpack it); `full=True` recomputes from
genesis at any size.

Most tests lower `verify.VERIFY_LIMIT` to 5 so a few rows stand for 50,000; one seeds 50,001 real rows.
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone

import pytest
from sqlalchemy import text

from app.config import get_settings
from app.db import SessionLocal, engine
from tests.integration.l54_helpers import seed_chain, tamper

SKIPPED_DETAIL = "chain too long for full verify"


@pytest.fixture
def small_limit(monkeypatch):
    from app.routers import verify
    monkeypatch.setattr(verify, "VERIFY_LIMIT", 5)
    return 5


def _checkpoint(org_id):
    """One pass of the proof job's chain check for this workspace (the only writer of checkpoints)."""
    from app import proof
    db = SessionLocal()
    try:
        out = proof.check_chain(db, uuid.UUID(org_id), get_settings(), datetime.now(timezone.utc))
        db.commit()
        return out
    finally:
        db.close()


def _verify_chain(org_id, **kw):
    """`verify_chain` as `GET /v1/verify` calls it: the checkpoint path is opt-in (rework 1, R2)."""
    from app.routers.verify import verify_chain
    kw.setdefault("from_checkpoint", True)
    db = SessionLocal()
    try:
        return verify_chain(db, uuid.UUID(org_id), **kw)
    finally:
        db.close()


def test_at_or_under_the_bound_the_answer_is_unchanged(make_org, client):
    org = make_org(access="demo")
    seed_chain(org["org_id"], 3)
    assert _verify_chain(org["org_id"]) == (True, None, "chain intact")
    r = client.get("/v1/verify", headers=org["auth"])
    assert r.status_code == 200, r.text
    assert list(r.json()) == ["ok", "count", "first_broken_seq", "detail", "last_anchor"], r.json()


def test_above_the_real_bound_no_checkpoint_is_the_skip_byte_for_byte_then_a_checkpoint_serves(make_org, client):
    org = make_org(access="demo")
    head = seed_chain(org["org_id"], 50_001)
    assert _verify_chain(org["org_id"]) == (None, None, SKIPPED_DETAIL)
    r = client.get("/v1/verify", headers=org["auth"])
    assert r.content == json.dumps({"ok": False, "count": 50_001, "first_broken_seq": None,
                                    "detail": SKIPPED_DETAIL, "last_anchor": None},
                                   separators=(",", ":")).encode(), r.content
    assert _checkpoint(org["org_id"]).result == "pass"
    seed_chain(org["org_id"], 10, start_seq=50_002, prev=head)
    body = client.get("/v1/verify", headers=org["auth"]).json()
    assert body["ok"] is True and body["first_broken_seq"] is None and body["count"] == 50_011, body
    assert (body["verified_from_seq"], body["verified_to_seq"]) == (50_001, 50_011), body
    assert body["checkpoint"]["seq"] == 50_001 and body["checkpoint"]["chain_hash"] == head, body


def test_a_checkpoint_serves_and_a_break_after_it_names_its_seq(make_org, client, small_limit):
    org = make_org(access="demo")
    head = seed_chain(org["org_id"], 8)
    assert _verify_chain(org["org_id"]) == (None, None, SKIPPED_DETAIL)
    assert _checkpoint(org["org_id"]).result == "pass"
    seed_chain(org["org_id"], 3, start_seq=9, prev=head)
    out = _verify_chain(org["org_id"])
    assert out == (True, None, "chain intact")
    assert (out.from_seq, out.to_seq, out.checkpoint.seq) == (8, 11, 8)
    tamper(org["org_id"], 10)
    assert _verify_chain(org["org_id"]) == (False, 10, "chain hash mismatch at seq 10")
    body = client.get("/v1/verify", headers=org["auth"]).json()
    assert body["ok"] is False and body["first_broken_seq"] == 10, body


def test_a_changed_stored_hash_at_the_checkpoint_is_a_break_at_or_before_it(make_org, small_limit):
    org = make_org(access="demo")
    head = seed_chain(org["org_id"], 8)
    _checkpoint(org["org_id"])
    seed_chain(org["org_id"], 2, start_seq=9, prev=head)
    tamper(org["org_id"], 8, rechain_hash="f" * 64)
    ok, at, why = _verify_chain(org["org_id"])
    assert (ok, at) == (False, 8) and "at or before seq 8" in why, why


def test_an_untrusted_checkpoint_does_not_serve(make_org, small_limit):
    """Older than 8 days, or retired by a failed recompute from genesis: today's skip, not a pass."""
    org = make_org(access="demo")
    seed_chain(org["org_id"], 8)
    _checkpoint(org["org_id"])
    assert _verify_chain(org["org_id"])[0] is True
    with engine.begin() as conn:
        conn.execute(text("UPDATE chain_checkpoints SET genesis_at = now() - interval '8 days 1 minute' "
                          "WHERE org_id = :o"), {"o": org["org_id"]})
    assert _verify_chain(org["org_id"]) == (None, None, SKIPPED_DETAIL)
    with engine.begin() as conn:
        conn.execute(text("UPDATE chain_checkpoints SET genesis_at = now(), retired_at = now() "
                          "WHERE org_id = :o"), {"o": org["org_id"]})
    assert _verify_chain(org["org_id"]) == (None, None, SKIPPED_DETAIL)


def test_a_tail_longer_than_the_bound_after_the_newest_checkpoint_is_skipped(make_org, small_limit):
    org = make_org(access="demo")
    head = seed_chain(org["org_id"], 8)
    _checkpoint(org["org_id"])
    seed_chain(org["org_id"], 6, start_seq=9, prev=head)
    assert _verify_chain(org["org_id"]) == (None, None, SKIPPED_DETAIL)


def test_another_workspaces_checkpoint_never_serves(make_org, small_limit):
    a, b = make_org(access="demo"), make_org(access="demo")
    seed_chain(a["org_id"], 8)
    seed_chain(b["org_id"], 8)
    _checkpoint(a["org_id"])
    assert _verify_chain(b["org_id"]) == (None, None, SKIPPED_DETAIL)


def test_full_recomputes_from_genesis_at_any_size(make_org, small_limit):
    org = make_org(access="demo")
    seed_chain(org["org_id"], 8)
    assert _verify_chain(org["org_id"], full=True) == (True, None, "chain intact")
    tamper(org["org_id"], 2)
    assert _verify_chain(org["org_id"], full=True) == (False, 2, "chain hash mismatch at seq 2")


def test_the_drill_and_the_cutover_scripts_still_unpack_three(make_org):
    org = make_org(access="demo")
    seed_chain(org["org_id"], 2)
    from app.routers.verify import verify_chain
    db = SessionLocal()
    try:
        ok, at, why = verify_chain(db, uuid.UUID(org["org_id"]))          # the drill's own line
        assert (ok, at, why) == (True, None, "chain intact")
        ok, at, why = verify_chain(db, uuid.UUID(org["org_id"]), full=True)
        assert ok is True
    finally:
        db.close()


def test_the_anchor_cross_check_answers_inside_the_recomputed_range(make_org, client, small_limit):
    org = make_org(access="demo")
    head = seed_chain(org["org_id"], 8)
    _checkpoint(org["org_id"])
    head = seed_chain(org["org_id"], 3, start_seq=9, prev=head)
    from app.anchor import anchor_org
    db = SessionLocal()
    try:
        assert anchor_org(db, uuid.UUID(org["org_id"]), force=True).status == "confirmed"
    finally:
        db.close()
    body = client.get("/v1/verify", headers=org["auth"]).json()
    assert body["ok"] is True and body["last_anchor"]["last_seq"] == 11, body
    assert body["last_anchor"]["matches_current_chain"] is True, body
    tamper(org["org_id"], 11, rechain_hash="e" * 64)
    body = client.get("/v1/verify", headers=org["auth"]).json()
    assert body["ok"] is False and body["last_anchor"]["matches_current_chain"] is None, body


def test_only_the_verify_route_reads_a_checkpoint_and_every_other_caller_keeps_the_skip(make_org, make_staff,
                                                                                        staff_login, client,
                                                                                        small_limit):
    """Rework 1, R2: the checkpoint path is opt-in (`from_checkpoint=True`), passed only by `GET /v1/verify`. The
    staff per-tenant verify, the coverage report and the drill and cutover scripts on the VM call
    `verify_chain(db, org_id)` and keep the skip above the limit."""
    org = make_org(access="demo")
    seed_chain(org["org_id"], 8)
    assert _checkpoint(org["org_id"]).result == "pass"
    from app.routers.verify import verify_chain
    db = SessionLocal()
    try:
        assert verify_chain(db, uuid.UUID(org["org_id"])) == (None, None, SKIPPED_DETAIL)
    finally:
        db.close()
    staff = make_staff(role="viewer")
    r = staff_login(staff["email"], staff["password"]).get(f"/admin/v1/organizations/{org['org_id']}/verify")
    assert r.status_code == 200 and r.json()["ok"] is False and r.json()["detail"] == SKIPPED_DETAIL, r.text
    cov = client.get("/v1/coverage", headers=org["auth"]).json()
    assert cov["chain_verification"] == "not_checked", cov
    body = client.get("/v1/verify", headers=org["auth"]).json()
    assert body["ok"] is True and body["checkpoint"]["seq"] == 8, body


def _chain_pass(org_id, now):
    """The proof job's chain check for one workspace, recorded as a pass records it."""
    from app import proof
    oid = uuid.UUID(org_id)
    db = SessionLocal()
    try:
        out = proof.check_chain(db, oid, get_settings(), now)
        proof.record(db, "chain", oid, out, now)
        db.commit()
        return out
    finally:
        db.close()


def test_a_break_the_proof_job_found_stays_a_break_when_no_checkpoint_serves(make_org, client, small_limit):
    """Rework 1, R3: a failed recompute from genesis retires every checkpoint, so the next answer above the limit was
    the neutral skip and hid the break. When the workspace's newest `chain` result failed at a seq, `/v1/verify`
    answers that seq, saying the proof job found it and when; a newer pass gives the skip back."""
    from app import proof
    org = make_org(access="demo")
    seed_chain(org["org_id"], 8)
    tamper(org["org_id"], 2)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    out = _chain_pass(org["org_id"], now)
    assert out.result == "fail" and out.evidence["first_broken_seq"] == 2, out
    body = client.get("/v1/verify", headers=org["auth"]).json()
    assert body["ok"] is False and body["first_broken_seq"] == 2, body
    assert "proof job" in body["detail"] and proof.canonical_time(now) in body["detail"], body
    assert "chain hash mismatch at seq 2" in body["detail"] and "checkpoint" not in body, body
    with engine.begin() as conn:                      # a newer pass: the job no longer reports a break
        conn.execute(text("INSERT INTO proof_checks (id, org_id, check_name, result, ran_at, evidence, "
                          "evidence_hash) VALUES (:i, :o, 'chain', 'pass', :at, '{}', :h)"),
                     {"i": uuid.uuid4(), "o": org["org_id"], "at": now.replace(year=now.year + 1), "h": "0" * 64})
    assert client.get("/v1/verify", headers=org["auth"]).json()["detail"] == SKIPPED_DETAIL
