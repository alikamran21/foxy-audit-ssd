"""L63 · publishing the digest (f5-live-proof.md, section 10.4, 2 and Amendment 13, 4 and MAIN's additions).

In the anchor thread, after the staff chain: for each live workspace whose newest digest is not yet published,
longest-unpublished first and at most 20 a sweep, the digests after the newest confirmed publication are recomputed
from the rows and linked to it (every day, at the first publication), and only then is the newest one sent through
the ledger anchor's own provider (`anchor.run_provider`). A mismatch refuses, a provider error is kept on the row
(redacted, its type first) and retried at the next sweep, and staff are alerted once per set of failing workspaces.
The stub provider publishes nothing. Nothing about `chain_anchors` or any reader of it changes.
"""

from __future__ import annotations

import types
from datetime import timedelta

import pytest
from sqlalchemy import text

from app import anchor, proof_digest as pd
from app.anchor import AnchorReceipt
from app.config import get_settings
from app.db import SessionLocal, engine
from tests.integration.l54_helpers import seed_chain
from tests.integration.l63_helpers import add_result, at, digests, make, today

CONTRACT = "0x4D4F3359cA43874f9e7e9E158f6E7209dD984F4E"


@pytest.fixture
def evm(monkeypatch):
    """Anchoring on, the EVM provider replaced by a recorder (no network)."""
    s = get_settings()
    monkeypatch.setattr(s, "anchor_enabled", True)
    monkeypatch.setattr(s, "anchor_provider", "evm")
    monkeypatch.setattr(s, "anchor_evm_contract", CONTRACT)
    sent = []

    def provider(root, settings):
        sent.append(root)
        return AnchorReceipt(chain="sepolia", status="confirmed", tx_hash="0x" + f"{len(sent):064x}",
                             block_number=100 + len(sent))

    monkeypatch.setitem(anchor._PROVIDERS, "evm", provider)
    return sent


def _publish():
    db = SessionLocal()
    try:
        return pd.publish_due(db, get_settings())
    finally:
        db.close()


def _sealed(org, days=3):
    d0 = today() - timedelta(days=days)
    for i in range(days):
        add_result(org["org_id"], "chain", at(d0 + timedelta(days=i)))
    make(at(today(), 3))
    return digests(org["org_id"])


def test_the_newest_digest_is_published_once(make_org, evm):
    org = make_org(access="demo")
    rows = _sealed(org)
    assert _publish() == 1
    assert evm == [rows[-1]["digest"]]
    newest = digests(org["org_id"])[-1]
    assert newest["published_status"] == "confirmed" and newest["published_chain"] == "sepolia"
    assert newest["published_contract"] == CONTRACT and newest["published_tx"] == "0x" + f"{1:064x}"
    assert newest["published_block"] == 101 and newest["published_confirmed_at"] is not None
    assert [r["published_status"] for r in digests(org["org_id"])[:-1]] == [None, None]
    assert _publish() == 0 and len(evm) == 1, "the same digest is not published twice"


def test_the_stub_provider_and_anchoring_off_publish_nothing(make_org, evm, monkeypatch):
    org = make_org(access="demo")
    _sealed(org)
    monkeypatch.setattr(get_settings(), "anchor_provider", "stub")
    assert _publish() == 0
    monkeypatch.setattr(get_settings(), "anchor_provider", "evm")
    monkeypatch.setattr(get_settings(), "anchor_enabled", False)
    assert _publish() == 0
    assert evm == [] and {r["published_status"] for r in digests(org["org_id"])} == {None}


def test_a_changed_result_refuses_the_publication_naming_its_day(make_org, evm):
    org = make_org(access="demo")
    rows = _sealed(org)
    with engine.begin() as conn:
        conn.execute(text("UPDATE proof_checks SET evidence_hash = :h WHERE org_id = :o AND ran_at >= :a "
                          "AND ran_at < :b"), {"h": "f" * 64, "o": org["org_id"], "a": at(rows[1]["day"], 0, 0, 0),
                                               "b": at(rows[1]["day"], 23, 59, 59)})
    _publish()
    assert evm == []
    newest = digests(org["org_id"])[-1]
    assert newest["published_status"] == "failed", newest
    assert newest["published_detail"] == f"digest chain check failed: day {rows[1]['day'].isoformat()}", newest


def test_only_the_days_after_the_newest_confirmed_publication_are_checked(make_org, evm):
    """Amendment 13, 4: earlier days are sealed on the chain already, and check 16 recomputes them every night."""
    org = make_org(access="demo")
    rows = _sealed(org, 2)
    assert _publish() == 1
    add_result(org["org_id"], "chain", at(today()))
    make(at(today() + timedelta(days=1), 3))
    with engine.begin() as conn:                              # a change before the confirmed publication
        conn.execute(text("UPDATE proof_checks SET evidence_hash = :h WHERE org_id = :o AND ran_at < :b"),
                     {"h": "e" * 64, "o": org["org_id"], "b": at(rows[0]["day"], 23, 59, 59)})
    assert _publish() == 1 and len(evm) == 2


def test_a_broken_link_to_the_last_publication_refuses(make_org, evm):
    org = make_org(access="demo")
    _sealed(org, 2)
    _publish()
    add_result(org["org_id"], "chain", at(today()))
    make(at(today() + timedelta(days=1), 3))
    with engine.begin() as conn:
        conn.execute(text("UPDATE proof_digests SET prev = :p WHERE org_id = :o AND day = :d"),
                     {"p": "1" * 64, "o": org["org_id"], "d": today()})
    _publish()
    assert len(evm) == 1 and digests(org["org_id"])[-1]["published_status"] == "failed"


def test_a_provider_error_is_kept_redacted_and_retried(make_org, evm, monkeypatch):
    org = make_org(access="demo")
    _sealed(org)
    monkeypatch.setattr(get_settings(), "anchor_evm_rpc_url", "https://rpc.example/v2/SECRETKEY")

    def broken(root, settings):
        raise RuntimeError("could not reach https://rpc.example/v2/SECRETKEY")

    monkeypatch.setitem(anchor._PROVIDERS, "evm", broken)
    _publish()
    newest = digests(org["org_id"])[-1]
    assert newest["published_status"] == "failed" and "SECRETKEY" not in newest["published_detail"]
    assert newest["published_detail"].startswith("RuntimeError: "), newest
    monkeypatch.setitem(anchor._PROVIDERS, "evm", lambda root, s: AnchorReceipt(
        chain="sepolia", status="confirmed", tx_hash="0x" + "9" * 64, block_number=5))
    assert _publish() == 1
    newest = digests(org["org_id"])[-1]
    assert newest["published_status"] == "confirmed" and newest["published_detail"] is None


def test_at_most_twenty_a_sweep_the_longest_unpublished_first(make_org, evm, monkeypatch):
    monkeypatch.setattr(pd, "PUBLISH_PER_SWEEP", 2)
    old, older, new = make_org(access="demo"), make_org(access="demo"), make_org(access="demo")
    _sealed(old, 2)
    _sealed(older, 4)
    _sealed(new, 1)
    assert _publish() == 2
    published = {o["org_id"] for o in (old, older, new) if digests(o["org_id"])[-1]["published_status"]}
    assert published == {old["org_id"], older["org_id"]}, "the two whose oldest unpublished day is oldest go first"
    assert _publish() == 1 and digests(new["org_id"])[-1]["published_status"] == "confirmed"


def test_no_ledger_anchor_reader_sees_a_digest(make_org, evm, login):
    org = make_org(access="demo")
    seed_chain(org["org_id"], 3)
    with engine.begin() as conn:
        before = conn.execute(text("SELECT count(*) FROM chain_anchors")).scalar()
    c = login(org["admin_email"], org["admin_password"])
    anchors_before = c.get("/v1/anchors").json()
    verify_before = c.get("/v1/verify").json()
    _sealed(org)
    _publish()
    assert len(evm) == 1
    with engine.begin() as conn:
        assert conn.execute(text("SELECT count(*) FROM chain_anchors")).scalar() == before
    assert c.get("/v1/anchors").json() == anchors_before
    after = c.get("/v1/verify").json()
    assert {k: v for k, v in after.items() if k not in ("verified_at", "generated_at")} == \
        {k: v for k, v in verify_before.items() if k not in ("verified_at", "generated_at")}


def test_failures_alert_staff_once_per_set(make_org, evm, monkeypatch):
    sent = []
    import app.email as email_mod
    monkeypatch.setattr(get_settings(), "alert_email", "ops@test.dev")
    monkeypatch.setattr(email_mod, "send_email", lambda **k: sent.append(k) or True)
    org = make_org(access="demo")
    _sealed(org)
    monkeypatch.setitem(anchor._PROVIDERS, "evm", lambda r, s: (_ for _ in ()).throw(RuntimeError("down")))
    _publish()
    db = SessionLocal()
    try:
        assert pd.alert_publish_failures(db, get_settings()) is True
        assert pd.alert_publish_failures(db, get_settings()) is False, "once per set"
    finally:
        db.close()
    assert len(sent) == 1 and org["org_id"] not in str(sent[0]), sent


def test_a_refused_workspace_does_not_hold_the_sweeps_places(make_org, evm, monkeypatch):
    """Rework 1, 3 (Amendment 15): a workspace whose digest chain is refused never gets a confirmed day, so by the
    longest-unpublished order alone it led every sweep. A newest digest never tried now goes before any retried one."""
    monkeypatch.setattr(pd, "PUBLISH_PER_SWEEP", 1)
    refused = make_org(access="demo")
    _sealed(refused, 4)                                       # the older first day
    with engine.begin() as conn:
        conn.execute(text("UPDATE proof_checks SET evidence_hash = :h WHERE org_id = :o"),
                     {"h": "f" * 64, "o": refused["org_id"]})
    assert _publish() == 0
    assert digests(refused["org_id"])[-1]["published_status"] == "failed"
    healthy = make_org(access="demo")
    _sealed(healthy, 2)
    assert _publish() == 1, "the next sweep's one place goes to the digest never tried"
    newest = digests(healthy["org_id"])[-1]
    assert newest["published_status"] == "confirmed" and evm == [newest["digest"]], newest


def test_a_sweep_starts_no_publication_after_its_time_limit(make_org, evm, monkeypatch):
    """Rework 1, 4: each publication can wait 180 s for its receipt, in the ledger anchor's thread. None starts once
    300 s have passed since the sweep's first (`time.monotonic`); the rest wait for the next sweep, in the same order.
    Here each call moves the clock on 200 s: two are tried and the third is left untried."""
    clock = [1000.0]
    monkeypatch.setattr(pd, "time", types.SimpleNamespace(monotonic=lambda: clock[0]), raising=False)

    def slow(root, settings):
        clock[0] += 200
        evm.append(root)
        return AnchorReceipt(chain="sepolia", status="confirmed", tx_hash="0x" + f"{len(evm):064x}", block_number=1)

    monkeypatch.setitem(anchor._PROVIDERS, "evm", slow)
    orgs = [make_org(access="demo") for _ in range(3)]
    for i, org in enumerate(orgs):
        _sealed(org, 3 - i)                                   # first days apart: the order is fixed
    assert _publish() == 2
    tried = [digests(o["org_id"])[-1]["published_attempted_at"] for o in orgs]
    assert tried[0] is not None and tried[1] is not None and tried[2] is None, tried
    assert _publish() == 1 and digests(orgs[2]["org_id"])[-1]["published_status"] == "confirmed"


def test_each_publication_carries_its_own_times(make_org, evm, monkeypatch):
    """Rework 2, 3 (Amendment 16): every publication of a sweep was stamped with the sweep's start, so a digest sent
    minutes into it showed a confirmation earlier than its transaction's block. The attempt is stamped when it starts
    and the confirmation when the receipt comes back: the sweep's `now` plus the `time.monotonic` time since the
    sweep's first publication began. Here each publication moves the clock on 200 s."""
    clock = [1000.0]
    monkeypatch.setattr(pd, "time", types.SimpleNamespace(monotonic=lambda: clock[0]), raising=False)

    def slow(root, settings):
        clock[0] += 200
        evm.append(root)
        return AnchorReceipt(chain="sepolia", status="confirmed", tx_hash="0x" + f"{len(evm):064x}", block_number=1)

    monkeypatch.setitem(anchor._PROVIDERS, "evm", slow)
    orgs = [make_org(access="demo") for _ in range(2)]
    for i, org in enumerate(orgs):
        _sealed(org, 2 - i)                                   # first days apart: the order is fixed
    now = at(today(), 4, 0, 0)
    db = SessionLocal()
    try:
        assert pd.publish_due(db, get_settings(), now) == 2
    finally:
        db.close()
    s = timedelta(seconds=1)
    times = [(r["published_attempted_at"], r["published_confirmed_at"]) for r in
             (digests(o["org_id"])[-1] for o in orgs)]
    assert times == [(now, now + 200 * s), (now + 200 * s, now + 400 * s)], times
