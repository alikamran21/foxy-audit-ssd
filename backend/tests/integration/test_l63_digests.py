"""L63 · the day digest (f5-live-proof.md, section 10.4, 1 and Amendment 13, 1 and 5).

One row per workspace and UTC day in `proof_digests`: the four lists of the day (the workspace's results, the
platform's results, the receipts, the listed staff actions), each in order of time, then name, then hash; each list's
root and count; the digest over them and the previous day's digest. A day closes at 01:00 UTC the next day. Every live
workspace gets a digest for each closed day it lacks, in order, from the day of its first result, including a day with
nothing; they are made at the start of each proof pass. A staff item's leaf binds its seq, action and time to its
staff-chain hash; a receipt's hash covers its fields with times to the second.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from app import proof, proof_digest as pd
from app.db import engine
from tests.integration.l63_helpers import add_receipt, add_result, add_staff_action, at, digests, make, today


def _ws(org):
    return org["org_id"]


def test_each_closed_day_from_the_first_result_gets_one_chained_digest(make_org):
    org = make_org(access="demo")
    d0 = today() - timedelta(days=3)
    add_result(_ws(org), "chain", at(d0))
    now = at(today(), 3)
    assert make(now) == 3                                   # d0, d0+1 (nothing that day) and d0+2
    rows = digests(_ws(org))
    assert [r["day"] for r in rows] == [d0, d0 + timedelta(days=1), d0 + timedelta(days=2)]
    prev = None
    for r in rows:
        assert r["prev"] == prev
        roots = {k: r[f"{k}_root"] for k in pd.LISTS}
        counts = {k: r[f"{k}_count"] for k in pd.LISTS}
        assert r["digest"] == pd.digest_of(workspace=_ws(org), day=r["day"], prev=prev, roots=roots, counts=counts)
        assert r["made_at"] == now and r["published_status"] is None
        prev = r["digest"]
    assert rows[1]["results_count"] == 0 and rows[1]["results_root"] == pd.list_root([])
    assert make(now) == 0, "a second run adds nothing"


def test_a_day_closes_at_one_in_the_morning(make_org):
    org = make_org(access="demo")
    d0 = today() - timedelta(days=1)
    add_result(_ws(org), "chain", at(d0))
    assert make(at(today(), 0, 59, 59)) == 0
    assert make(at(today(), 1, 0, 0)) == 1


def test_a_workspace_with_no_result_gets_none_and_another_workspaces_rows_stay_out(make_org):
    org, other, idle = make_org(access="demo"), make_org(access="demo"), make_org(access="demo")
    d0 = today() - timedelta(days=1)
    mine = add_result(_ws(org), "chain", at(d0))
    add_result(_ws(other), "chain", at(d0, 6))
    make(at(today(), 3))
    assert digests(_ws(idle)) == []
    (row,) = digests(_ws(org))
    assert row["results_count"] == 1 and row["results_root"] == pd.list_root([mine])


def test_the_four_lists_are_the_days_in_canonical_order(make_org, make_staff):
    org = make_org(access="demo")
    staff = make_staff()
    d0 = today() - timedelta(days=1)
    nxt = d0 + timedelta(days=1)
    # results: two at one time, ordered by name; one the day after (not in d0's list)
    h_grading = add_result(_ws(org), "grading", at(d0, 9))
    h_chain = add_result(_ws(org), "chain", at(d0, 9))
    h_early = add_result(_ws(org), "keys", at(d0, 4))
    add_result(_ws(org), "chain", at(nxt, 0, 0, 1))
    p1 = add_result(None, "retention", at(d0, 9))
    # receipts: two in one second, the later microsecond first by name; times to the second in the hash
    t = at(d0, 23, 55, 1).replace(microsecond=900000)
    add_receipt(_ws(org), "login_events", t)
    add_receipt(_ws(org), "known_devices", t.replace(microsecond=100000), period_days=365)
    # staff: one listed, one not listed (a platform action), one on another workspace
    seq, chain = add_staff_action(staff["id"], _ws(org), "org.plan.set", at(d0, 14).replace(microsecond=120000))
    add_staff_action(staff["id"], _ws(org), "config.update", at(d0, 15))
    add_staff_action(staff["id"], str(uuid.uuid4()), "org.plan.set", at(d0, 16))
    make(at(today(), 3))
    (row,) = digests(_ws(org))
    assert row["results_root"] == pd.list_root([h_early, h_chain, h_grading])
    assert row["platform_root"] == pd.list_root([p1]) and row["platform_count"] == 1
    receipts = [pd.receipt_hash(pd.receipt_fields(kind=k, day=d0, removed=3, period_days=p,
                                                  cutoff=t.replace(microsecond=0) - timedelta(days=p),
                                                  purged_at=t.replace(microsecond=0)))
                for k, p in (("known_devices", 365), ("login_events", 30))]
    assert row["receipts_root"] == pd.list_root(receipts) and row["receipts_count"] == 2
    leaf = pd.staff_leaf(seq=seq, action="org.plan.set", at=at(d0, 14), staff_chain_hash=chain)
    assert row["staff_root"] == pd.list_root([leaf]) and row["staff_count"] == 1


def test_a_deleted_workspace_gets_no_more_digests(make_org):
    org = make_org(access="demo")
    d0 = today() - timedelta(days=2)
    add_result(_ws(org), "chain", at(d0))
    make(at(d0 + timedelta(days=1), 3))
    assert len(digests(_ws(org))) == 1
    with engine.begin() as conn:
        conn.execute(text("UPDATE organizations SET deleted_at = now() WHERE id = :o"), {"o": _ws(org)})
    assert make(at(today(), 3)) == 0


def test_digests_are_made_at_the_start_of_the_pass(make_org, monkeypatch):
    """Amendment 13, 5: a pass begun after 01:00 seals yesterday before any check runs, so check 16 in the same pass
    reads it."""
    org = make_org(access="demo")
    d0 = today() - timedelta(days=1)
    add_result(_ws(org), "chain", at(d0))
    seen = []
    monkeypatch.setattr(proof, "check_keys", lambda db, oid, s, now: seen.append(len(digests(oid))) or None)
    proof.run_pass(now=at(today(), 1, 30))
    assert seen and seen[0] == 1, seen


def test_a_failure_on_one_workspace_does_not_stop_the_others(make_org, monkeypatch):
    a, b = make_org(access="demo"), make_org(access="demo")
    d0 = today() - timedelta(days=1)
    add_result(_ws(a), "chain", at(d0))
    add_result(_ws(b), "chain", at(d0))
    real = pd._make_for

    def flaky(db, oid, now):
        if str(oid) == _ws(a):
            raise RuntimeError("words that must not be logged")
        return real(db, oid, now)

    monkeypatch.setattr(pd, "_make_for", flaky)
    assert make(at(today(), 3)) == 1
    assert digests(_ws(a)) == [] and len(digests(_ws(b))) == 1

