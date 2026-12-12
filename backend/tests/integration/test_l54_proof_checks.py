"""L54 · Live proof's checks, each shown failing on the thing it checks (f5-live-proof.md, section 3 and Amendment 1).

`app.proof` runs ten checks: seven per workspace (`chain`, `anchor`, `local_checks`, `grading`, `capture`, `keys`,
`egress`, L56, in test_l56_egress.py) and
three for the platform (`retention`, `restore`, `isolation`; `retention` in test_l54_step_markers.py, `isolation` in
test_l54_isolation_probe.py). A result is `pass`, `fail`, `not_run` or `not_configured`, never `pass` before it ran.
Each check's evidence holds the numbers it judged by: counts, seqs and times, never a record's content, a key, a
ciphertext or a key id (Amendment 1, E).
"""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import text

from app.config import get_settings
from app.db import SessionLocal, engine
from tests.integration.l54_helpers import seed_chain, stored_hash, tamper


def _now():
    return datetime.now(timezone.utc).replace(microsecond=0)


def _run(name, org_id=None, now=None):
    from app import proof
    fn = getattr(proof, f"check_{name}")
    db = SessionLocal()
    try:
        if org_id is None:
            out = fn(db, get_settings(), now or _now())
        else:
            out = fn(db, uuid.UUID(str(org_id)), get_settings(), now or _now())
        db.commit()
        return out
    finally:
        db.close()


def _force_genesis(monkeypatch, now=None):
    """Make today every workspace's weekly slot and forget this process's record of today's recomputes."""
    from app import checkpoints, proof
    day = checkpoints.day_index(now or _now())
    monkeypatch.setattr(checkpoints, "genesis_slot", lambda org_id: day)
    proof._GENESIS_DONE.clear()


def _avoid_genesis(monkeypatch, now=None):
    """Make every workspace's weekly slot a day other than today."""
    from app import checkpoints
    day = checkpoints.day_index(now or _now())
    monkeypatch.setattr(checkpoints, "genesis_slot", lambda org_id: (day + 1) % 7)


def _checkpoints(org_id):
    with engine.connect() as conn:
        return [dict(r._mapping) for r in conn.execute(text(
            "SELECT seq, method, from_seq, lineage_id, retired_at, rows_recomputed FROM chain_checkpoints "
            "WHERE org_id = :o ORDER BY made_at, seq"), {"o": str(org_id)})]


@pytest.fixture(autouse=True)
def _fresh_genesis_memory():
    from app import proof
    proof._GENESIS_DONE.clear()
    yield
    proof._GENESIS_DONE.clear()


# ── 1 · chain ────────────────────────────────────────────────────────────────────────────────────────────────────

def test_chain_no_records_writes_nothing(make_org):
    assert _run("chain", make_org()["org_id"]) is None


def test_chain_first_pass_recomputes_from_genesis_then_from_its_checkpoint(make_org):
    oid = make_org()["org_id"]
    head = seed_chain(oid, 6)
    first = _run("chain", oid)
    assert first.result == "pass" and first.evidence["method"] == "genesis", first
    assert (first.evidence["from_seq"], first.evidence["to_seq"], first.evidence["rows_recomputed"]) == (0, 6, 6)
    (cp,) = _checkpoints(oid)
    assert (cp["seq"], cp["method"], cp["from_seq"]) == (6, "genesis", 0)
    seed_chain(oid, 4, start_seq=7, prev=head)
    second = _run("chain", oid)
    assert second.result == "pass" and second.evidence["method"] == "checkpoint", second
    assert (second.evidence["from_seq"], second.evidence["to_seq"], second.evidence["rows_recomputed"]) == (6, 10, 4)
    cps = _checkpoints(oid)
    assert [(c["seq"], c["method"], c["from_seq"]) for c in cps] == [(6, "genesis", 0), (10, "checkpoint", 6)]
    assert cps[0]["lineage_id"] == cps[1]["lineage_id"]


def test_chain_fails_on_a_break_in_the_rows_after_its_checkpoint(make_org):
    oid = make_org()["org_id"]
    head = seed_chain(oid, 4)
    _run("chain", oid)
    seed_chain(oid, 3, start_seq=5, prev=head)
    tamper(oid, 6)
    out = _run("chain", oid)
    assert out.result == "fail" and out.evidence["first_broken_seq"] == 6, out
    assert [c["seq"] for c in _checkpoints(oid)] == [4], "a failed pass wrote a checkpoint"


def test_chain_fails_at_once_when_the_stored_hash_at_its_checkpoint_changed(make_org):
    """A rewrite re-chained over the checkpoint's seq is seen at the next pass, not only at the weekly recompute."""
    oid = make_org()["org_id"]
    seed_chain(oid, 4)
    _run("chain", oid)
    tamper(oid, 4, rechain_hash="d" * 64)
    out = _run("chain", oid)
    assert out.result == "fail" and out.evidence["first_broken_seq"] == 4, out
    assert "checkpoint" in out.evidence["detail"], out


def test_chain_a_planted_checkpoint_is_caught_by_the_weekly_recompute_from_genesis(make_org, monkeypatch):
    """The case section 5.1, 2 asks about: a row's content changed without touching any stored hash, and a
    checkpoint planted at the head of a fresh lineage, so every pass from it is clean. The weekly recompute trusts no
    checkpoint: it fails, names the row, and retires the lineage."""
    oid = make_org()["org_id"]
    seed_chain(oid, 6)
    tamper(oid, 2)
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO chain_checkpoints (id, org_id, lineage_id, seq, chain_hash, method, from_seq, "
                          "rows_recomputed, genesis_at) VALUES (:i, :o, :l, 6, :h, 'genesis', 0, 6, now())"),
                     {"i": uuid.uuid4(), "o": oid, "l": uuid.uuid4(), "h": stored_hash(oid, 6)})
    _avoid_genesis(monkeypatch)
    missed = _run("chain", oid)
    assert missed.result == "pass" and missed.evidence["method"] == "checkpoint", missed  # what the plant buys
    _force_genesis(monkeypatch)
    caught = _run("chain", oid)
    assert caught.result == "fail" and caught.evidence["method"] == "genesis", caught
    assert caught.evidence["first_broken_seq"] == 2, caught
    assert all(c["retired_at"] is not None for c in _checkpoints(oid)), _checkpoints(oid)


def test_chain_the_weekly_recompute_fails_on_a_chain_rewritten_under_a_confirmed_anchor(make_org, monkeypatch):
    """Rows 3 to 5 replaced by a consistent re-chain: every stored hash recomputes, and only the confirmed anchor's
    root, published before, disagrees."""
    oid = make_org()["org_id"]
    seed_chain(oid, 5)
    from app.anchor import anchor_org
    db = SessionLocal()
    try:
        assert anchor_org(db, uuid.UUID(oid), force=True).status == "confirmed"
    finally:
        db.close()
    with engine.begin() as conn:
        conn.execute(text("DELETE FROM audit_logs WHERE org_id = :o AND seq >= 3"), {"o": oid})
    seed_chain(oid, 3, start_seq=3, prev=stored_hash(oid, 2), meta=lambda s: {"provider": "openai", "model": "x"})
    _force_genesis(monkeypatch)
    out = _run("chain", oid)
    assert out.result == "fail" and out.evidence["first_broken_seq"] == 5, out
    assert "anchor" in out.evidence["detail"], out


def test_chain_after_a_failed_recompute_from_genesis_it_waits_a_day_before_the_next(make_org, monkeypatch):
    oid = make_org()["org_id"]
    seed_chain(oid, 4)
    tamper(oid, 1)
    assert _run("chain", oid).result == "fail"
    assert _run("chain", oid) is None, "a second full recompute within the day"
    later = _now() + timedelta(hours=25)
    assert _run("chain", oid, now=later).result == "fail"


# ── 2 · anchor ───────────────────────────────────────────────────────────────────────────────────────────────────

def _anchoring(monkeypatch, provider="evm"):
    s = get_settings()
    monkeypatch.setattr(s, "anchor_enabled", True)
    monkeypatch.setattr(s, "anchor_provider", provider)


def _anchor_row(oid, seq, root, *, at, status="confirmed"):
    with engine.begin() as conn:
        conn.execute(text("INSERT INTO chain_anchors (id, org_id, root_hash, last_seq, chain, status, anchored_at, "
                          "confirmed_at) VALUES (:i, :o, :r, :s, 'sepolia', :st, :at, :at)"),
                     {"i": uuid.uuid4(), "o": oid, "r": root, "s": seq, "st": status, "at": at})


def _grace(oid):
    from app.anchor import _stall_grace_seconds
    with engine.connect() as conn:
        tier = conn.execute(text("SELECT plan_tier FROM organizations WHERE id = :o"), {"o": oid}).scalar()
    return _stall_grace_seconds(get_settings(), tier)


def test_anchor_is_not_configured_when_anchoring_is_off_or_the_provider_is_the_stub(make_org, monkeypatch):
    oid = make_org()["org_id"]
    seed_chain(oid, 2)
    assert _run("anchor", oid).result == "not_configured"
    _anchoring(monkeypatch, "stub")
    out = _run("anchor", oid)
    assert out.result == "not_configured" and out.evidence["provider"] == "stub", out


def test_anchor_passes_on_time_and_fails_when_the_oldest_unanchored_record_is_older_than_the_grace(make_org,
                                                                                                    monkeypatch):
    _anchoring(monkeypatch)
    oid = make_org()["org_id"]
    grace = _grace(oid)
    head = seed_chain(oid, 3, created_at=_now() - timedelta(seconds=grace + 600))
    _anchor_row(oid, 3, head, at=_now() - timedelta(seconds=grace))
    seed_chain(oid, 1, start_seq=4, prev=head, created_at=_now() - timedelta(seconds=grace - 600))
    out = _run("anchor", oid)
    assert out.result == "pass" and out.evidence["grace_seconds"] == grace, out
    with engine.begin() as conn:
        conn.execute(text("UPDATE audit_logs SET created_at = now() - make_interval(secs => :g) "
                          "WHERE org_id = :o AND seq = 4"), {"g": grace + 60, "o": oid})
    late = _run("anchor", oid)
    assert late.result == "fail" and late.evidence["oldest_unanchored_seq"] == 4, late


def test_anchor_an_idle_workspace_whose_records_are_all_anchored_passes_however_old_the_anchor(make_org, monkeypatch):
    _anchoring(monkeypatch)
    oid = make_org()["org_id"]
    head = seed_chain(oid, 2, created_at=_now() - timedelta(days=40))
    _anchor_row(oid, 2, head, at=_now() - timedelta(days=39))
    out = _run("anchor", oid)
    assert out.result == "pass" and out.evidence["oldest_unanchored_seq"] is None, out


def test_anchor_fails_when_the_newest_confirmed_root_is_not_the_stored_hash_at_its_seq(make_org, monkeypatch):
    _anchoring(monkeypatch)
    oid = make_org()["org_id"]
    seed_chain(oid, 3)
    _anchor_row(oid, 3, "a" * 64, at=_now())
    out = _run("anchor", oid)
    assert out.result == "fail" and out.evidence["root_matches_stored"] is False, out


def test_anchor_a_failed_receipt_is_not_a_witness(make_org, monkeypatch):
    _anchoring(monkeypatch)
    oid = make_org()["org_id"]
    grace = _grace(oid)
    head = seed_chain(oid, 2, created_at=_now() - timedelta(seconds=grace + 60))
    _anchor_row(oid, 2, head, at=_now(), status="failed")
    out = _run("anchor", oid)
    assert out.result == "fail" and out.evidence["covered_to_seq"] is None, out


# ── 3 · local_checks ─────────────────────────────────────────────────────────────────────────────────────────────

GUARDED = {"provider": "openai", "decision": "blocked", "policy_rules": ["pii.email"],
           "ruleset_version": "2026.11", "ruleset_hash": "b" * 64}


def test_local_checks_is_not_configured_where_no_record_shows_a_local_check(make_org):
    oid = make_org()["org_id"]
    seed_chain(oid, 3)
    assert _run("local_checks", oid).result == "not_configured"


def test_local_checks_passes_when_every_acted_record_carries_its_decision_rules_and_ruleset(make_org):
    oid = make_org()["org_id"]
    seed_chain(oid, 4, event_type=lambda s: "blocked" if s % 2 else "interaction",
               meta=lambda s: GUARDED if s % 2 else {"provider": "openai", "decision": "allowed", "policy_rules": []})
    out = _run("local_checks", oid)
    # L56 (A7) · the evidence counts the records that state their mode instead of saying the SDK states none.
    assert out.result == "pass" and "sdk_states_mode" not in out.evidence, out
    assert (out.evidence["with_mode"], out.evidence["without_mode"]) == (0, 4), out


@pytest.mark.parametrize("event_type,meta,count", [
    ("blocked", {"policy_rules": ["pii.email"], "ruleset_version": "v", "ruleset_hash": "c" * 64},
     "acted_without_decision"),
    ("redacted", {"decision": "redacted", "policy_rules": []}, "acted_without_rules"),
])
def test_local_checks_fails_on_the_record_missing_what_the_rule_asks(make_org, event_type, meta, count):
    oid = make_org()["org_id"]
    seed_chain(oid, 3, event_type=lambda s: event_type if s == 2 else "blocked",
               meta=lambda s: meta if s == 2 else GUARDED)
    out = _run("local_checks", oid)
    assert out.result == "fail" and out.evidence[count] == 1 and out.evidence[f"{count}_newest_seq"] == 2, out


def test_local_checks_counts_a_rule_without_its_ruleset_and_does_not_fail_on_it(make_org):
    """Rework 1, R1: a rule without its ruleset has several live causes (`sdk/README.md`) and nothing on the record
    tells them apart, so it is counted, with its newest seq; only an acted record without its decision or its rules
    fails. L55 (#671, 3): the evidence names the rules it judged by, never an SDK version."""
    oid = make_org()["org_id"]
    seed_chain(oid, 3, event_type=lambda s: "interaction" if s == 2 else "blocked",
               meta=lambda s: {"decision": "allowed", "policy_rules": ["response_scan.degraded"]} if s == 2
               else GUARDED)
    out = _run("local_checks", oid)
    assert out.result == "pass", out
    assert out.evidence["rules_without_ruleset"] == 1 and out.evidence["rules_without_ruleset_newest_seq"] == 2, out
    # L56 (A7) · and a record made under block or redact without its decision.
    assert out.evidence["judged"] == ["acted_without_decision", "acted_without_rules", "guarded_without_decision"], out
    assert "ruleset_provenance_since" not in out.evidence, out


# ── 4 · grading ──────────────────────────────────────────────────────────────────────────────────────────────────

def test_grading_passes_when_nothing_waits_longer_than_an_hour_and_nothing_failed(make_org):
    oid = make_org()["org_id"]
    head = seed_chain(oid, 2)
    seed_chain(oid, 1, start_seq=3, prev=head, grading_status="pending", created_at=_now() - timedelta(minutes=50))
    out = _run("grading", oid)
    assert out.result == "pass" and out.evidence["pending"] == 1, out


@pytest.mark.parametrize("status,age,count", [("pending", 61, "pending_over_an_hour"),
                                              ("in_progress", 90, "pending_over_an_hour"),
                                              ("failed", 1, "failed")])
def test_grading_fails_on_a_record_waiting_over_an_hour_or_left_failed(make_org, status, age, count):
    oid = make_org()["org_id"]
    head = seed_chain(oid, 2)
    seed_chain(oid, 1, start_seq=3, prev=head, grading_status=status, created_at=_now() - timedelta(minutes=age))
    out = _run("grading", oid)
    assert out.result == "fail" and out.evidence[count] == 1, out


# ── 5 · capture ──────────────────────────────────────────────────────────────────────────────────────────────────

def test_capture_is_not_configured_without_client_sequences(make_org):
    oid = make_org()["org_id"]
    seed_chain(oid, 2)
    assert _run("capture", oid).result == "not_configured"


def test_capture_passes_on_continuous_client_sequences(make_org):
    oid = make_org()["org_id"]
    seed_chain(oid, 4, client=lambda s: ("c-a", s))
    out = _run("capture", oid)
    assert out.result == "pass" and out.evidence["missing_events"] == 0, out


@pytest.mark.parametrize("client,count", [(lambda s: ("c-a", s if s < 3 else s + 2), "missing_events"),
                                          (lambda s: ("c-a", min(s, 3)), "duplicate_client_sequences")])
def test_capture_fails_on_a_gap_or_a_duplicate(make_org, client, count):
    oid = make_org()["org_id"]
    seed_chain(oid, 4, client=client)
    out = _run("capture", oid)
    assert out.result == "fail" and out.evidence[count] >= 1, out


# ── 9 · keys ─────────────────────────────────────────────────────────────────────────────────────────────────────

def _kek() -> str:
    """The key list this run encrypts with: the fixed test key `conftest.py` sets, read rather than restated."""
    raw = get_settings().provider_key_encryption_key
    return raw.get_secret_value() if hasattr(raw, "get_secret_value") else raw


def _store_gemini_key(oid, plaintext, *, bound_to=None):
    from app.crypto_secrets import encrypt_secret
    from app.models import OrgPolicy
    token = encrypt_secret(plaintext, bound_to or oid, "gemini")
    db = SessionLocal()
    try:
        row = db.get(OrgPolicy, uuid.UUID(oid)) or OrgPolicy(org_id=uuid.UUID(oid))
        row.gemini_key_enc = token
        db.add(row)
        db.commit()
    finally:
        db.close()
    return token


def test_keys_is_not_configured_when_the_workspace_stores_none(make_org):
    out = _run("keys", make_org()["org_id"])
    assert out.result == "not_configured" and out.evidence["stored"] == 0, out


def test_keys_passes_under_the_first_key_and_fails_under_an_older_one(make_org, monkeypatch):
    from app.crypto_secrets import generate_encryption_key
    oid = make_org()["org_id"]
    _store_gemini_key(oid, "sk-canary-plain")
    assert _run("keys", oid).result == "pass"
    monkeypatch.setattr(get_settings(), "provider_key_encryption_key", f"{generate_encryption_key()},{_kek()}")
    out = _run("keys", oid)
    assert out.result == "fail" and out.evidence["columns"]["org_policies.gemini_key_enc"]["older"] == 1, out
    assert out.evidence["keys_held"] == 2


def test_keys_fails_on_a_secret_bound_to_another_workspace_and_when_the_kek_is_gone(make_org, monkeypatch):
    oid, other = make_org()["org_id"], make_org()["org_id"]
    _store_gemini_key(oid, "sk-canary-plain", bound_to=other)
    out = _run("keys", oid)
    assert out.result == "fail" and out.evidence["columns"]["org_policies.gemini_key_enc"]["mismatch"] == 1, out
    monkeypatch.setattr(get_settings(), "provider_key_encryption_key", "")
    gone = _run("keys", oid)
    assert gone.result == "fail" and gone.evidence["kek"] == "unset", gone


# ── 7 · restore ──────────────────────────────────────────────────────────────────────────────────────────────────

def test_restore_is_not_configured_without_a_backup_dir(monkeypatch):
    monkeypatch.setattr(get_settings(), "backup_dir", "")
    assert _run("restore").result == "not_configured"


@pytest.mark.parametrize("line,age_days,result", [
    (None, None, "fail"),
    ("not a pass line", None, "fail"),
    ("{at} passed foxy_20261103T020000Z.sql.gz.gpg 0123456789abcdef", 36, "fail"),
    ("{at} passed foxy_20261103T020000Z.sql.gz.gpg 0123456789abcdef", 34, "pass"),
])
def test_restore_reads_the_drills_marker(monkeypatch, tmp_path, line, age_days, result):
    monkeypatch.setattr(get_settings(), "backup_dir", str(tmp_path))
    if line is not None:
        at = (_now() - timedelta(days=age_days or 0)).strftime("%Y-%m-%dT%H:%M:%SZ")
        (tmp_path / "restore-drill-latest.txt").write_text(line.format(at=at) + "\n", encoding="utf-8")
    out = _run("restore")
    assert out.result == result, out
    assert out.evidence["interval_days"] == 35


# ── the pass: records, never-raise, and what evidence may hold ───────────────────────────────────────────────────

def _rows(table, where="", **p):
    with engine.connect() as conn:
        return [dict(r._mapping) for r in conn.execute(text(f"SELECT * FROM {table} {where}"), p)]


def test_a_pass_records_each_check_once_with_a_recomputable_hash_and_skips_record_checks_without_records(
        make_org, monkeypatch, tmp_path):
    from app import proof
    monkeypatch.setattr(get_settings(), "backup_dir", str(tmp_path))
    busy, empty = make_org()["org_id"], make_org()["org_id"]
    seed_chain(busy, 3)
    now = _now().replace(hour=2, minute=30)                 # L63 · a daily pass: check 16 records on this one only
    proof.run_pass(get_settings(), now)
    busy_rows = _rows("proof_checks", "WHERE org_id = :o", o=busy)
    assert sorted(r["check_name"] for r in busy_rows) == sorted(proof.WORKSPACE_CHECKS), busy_rows
    # L62 · `deletion`, like `keys`, runs for a workspace without records; L63 · so does `evidence_pack`.
    assert sorted(r["check_name"] for r in _rows("proof_checks", "WHERE org_id = :o", o=empty)) == [
        "deletion", "evidence_pack", "keys"]
    assert sorted(r["check_name"] for r in _rows("platform_proof_checks")) == sorted(proof.PLATFORM_CHECKS)
    # L63 · a later pass the same day records every other check again and nothing for check 16.
    proof.run_pass(get_settings(), now + timedelta(hours=1))
    names = [r["check_name"] for r in _rows("proof_checks", "WHERE org_id = :o", o=busy)]
    assert names.count("evidence_pack") == 1 and names.count("chain") == 2, names
    for r in busy_rows:
        assert r["evidence_hash"] == proof.evidence_hash(
            check=r["check_name"], org_id=r["org_id"], result=r["result"], ran_at=r["ran_at"],
            period_start=r["period_start"], period_end=r["period_end"], evidence=r["evidence"]), r


def test_a_check_that_raises_is_not_run_with_the_exceptions_type_only(make_org, monkeypatch):
    from app import proof
    oid = make_org()["org_id"]
    seed_chain(oid, 2)

    def boom(*a, **k):
        raise RuntimeError("words that must not be stored")

    monkeypatch.setattr(proof, "check_grading", boom)
    proof.run_pass(get_settings(), _now())
    (row,) = _rows("proof_checks", "WHERE org_id = :o AND check_name = 'grading'", o=oid)
    assert row["result"] == "not_run" and row["evidence"] == {"error": "RuntimeError"}, row
    others = {r["check_name"]: r["result"] for r in _rows("proof_checks", "WHERE org_id = :o", o=oid)}
    assert others["chain"] == "pass", others


def test_no_evidence_holds_content_a_key_a_ciphertext_a_key_id_or_on_the_platform_a_workspace(
        make_org, monkeypatch, tmp_path):
    """Amendment 1, E. Every label a record carries is a canary here, the workspace stores a key, and every row the
    pass writes is read for them."""
    from app import proof
    from app.crypto_secrets import key_ids
    monkeypatch.setattr(get_settings(), "backup_dir", str(tmp_path))
    _anchoring(monkeypatch)
    oid = make_org()["org_id"]
    canary = {"provider": "canary-provider", "model": "canary-model", "decision": "blocked",
              "policy_rules": ["canary.rule"], "ruleset_version": "canary-ruleset", "ruleset_hash": "9" * 64}
    seed_chain(oid, 4, event_type=lambda s: "blocked", meta=lambda s: canary, client=lambda s: ("canary-client", s))
    token = _store_gemini_key(oid, "sk-canary-plaintext")
    now = _now()
    proof.run_pass(get_settings(), now)
    with engine.connect() as conn:
        hashes = {h for row in conn.execute(text("SELECT prompt_hash, response_hash FROM audit_logs "
                                                 "WHERE org_id = :o"), {"o": oid}) for h in row}
    banned = {"canary", "sk-canary", token, *key_ids(), *hashes, *_kek().split(",")}
    workspace_rows = _rows("proof_checks", "WHERE org_id = :o", o=oid)
    platform_rows = _rows("platform_proof_checks")
    # L56 added `egress`; L62 three more; L63 `evidence_pack`, recorded only on its daily pass (after 02:00 UTC).
    daily = now.hour >= proof.EVIDENCE_PACK_HOUR
    assert len(workspace_rows) == 9 + daily and len(platform_rows) == 4, (now, [r["check_name"] for r in workspace_rows])
    for r in workspace_rows + platform_rows:
        blob = json.dumps(r["evidence"])
        assert not [b for b in banned if b and b in blob], (r["check_name"], blob)
    for r in platform_rows:
        assert oid not in json.dumps(r["evidence"]), r
