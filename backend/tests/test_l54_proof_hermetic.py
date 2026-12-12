"""L54 · Live proof, the parts that need no database (f5-live-proof.md, Amendment 1, A, B and D).

A. One canonical form for `evidence_hash`, pinned here on one fixed evidence so L57's verifier can recompute it: JSON
   with sorted keys, separators `,` and `:`, UTF-8 without ASCII escaping, times in UTC ISO 8601 to the second with
   `Z`, no floats; SHA-256 of that, hex. The document hashed is the check, the workspace (null for a platform check),
   the result, the three times and the evidence.
B. The weekly recompute from genesis is spread over the week by workspace: the workspace id's SHA-256 mod 7.
D. The isolation probe's table list is the posture-A roster of `tests/integration/test_force_rls_posture_a.py`, read
   from both files with `ast` (a table that lost its policy would drop out of a list read from the catalog).
"""

from __future__ import annotations

import ast
import hashlib
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
#: "u-umlaut n i-diaeresis", built from code points so no editor or tool rewrites it.
KEY = "".join(map(chr, (0xFC, 0x6E, 0xEF)))
CANONICAL = ('{"check":"chain","evidence":{"detail":"chain intact","method":"genesis","to_seq":3,"' + KEY
             + '":"x"},"period_end":null,"period_start":null,"ran_at":"2026-11-08T12:00:00Z","result":"pass",'
             '"workspace":"00000000-0000-0000-0000-000000000001"}')
PINNED = "2b871f60a3edcdbf673fef8e5863c56ac4b154eb2214ae1728ae84184b855164"
EVIDENCE = {"to_seq": 3, "method": "genesis", KEY: "x", "detail": "chain intact"}


def test_the_backup_runbook_names_the_restore_marker_its_pass_line_and_the_full_recompute():
    """Rework 1, R8: `check_restore` reads `BACKUP_DIR/restore-drill-latest.txt`; the runbook says the drill writes
    it, with a pass line in the exact form `proof._RESTORE_LINE` reads, and recomputes with `full=True`."""
    from app import proof
    runbook = (BACKEND.parent / "deploy" / "BACKUP_RUNBOOK.md").read_text(encoding="utf-8")
    assert proof.RESTORE_MARKER in runbook
    assert proof._RESTORE_LINE.search(runbook), "the runbook shows no pass line check_restore would read"
    assert "full=True" in runbook


def test_the_pinned_string_is_its_own_hash():
    assert hashlib.sha256(CANONICAL.encode("utf-8")).hexdigest() == PINNED


def test_the_canonical_form_and_the_pinned_hash():
    from app import proof
    at = datetime(2026, 11, 8, 17, 0, tzinfo=timezone(timedelta(hours=5)))          # the PC's session zone
    doc = {"check": "chain", "workspace": "00000000-0000-0000-0000-000000000001", "result": "pass",
           "ran_at": proof.canonical_time(at), "period_start": None, "period_end": None, "evidence": EVIDENCE}
    assert proof.canonical_json(doc) == CANONICAL
    for ran_at in (at, "2026-11-08T12:00:00Z", "2026-11-08T12:00:00+00:00"):
        assert proof.evidence_hash(check="chain", org_id=uuid.UUID(int=1), result="pass", ran_at=ran_at,
                                   period_start=None, period_end=None, evidence=EVIDENCE) == PINNED


def test_the_canonical_form_refuses_what_it_cannot_write_one_way():
    from app import proof
    with pytest.raises(ValueError):
        proof.canonical_time(datetime(2026, 11, 8, 12, 0, 0, 5, tzinfo=timezone.utc))      # sub-second
    with pytest.raises(ValueError):
        proof.canonical_time(datetime(2026, 11, 8, 12, 0))                                  # no zone
    with pytest.raises(TypeError):
        proof.canonical_json({"ratio": 0.5})                                                # a float
    with pytest.raises(TypeError):
        proof.canonical_json({"at": datetime(2026, 11, 8, tzinfo=timezone.utc)})           # a time not yet text


def test_the_weekly_recompute_is_spread_by_the_workspace_ids_hash():
    from app import checkpoints
    oid = uuid.UUID("12345678-1234-5678-1234-567812345678")
    assert checkpoints.genesis_slot(oid) == int(hashlib.sha256(oid.bytes).hexdigest(), 16) % 7
    slots = {checkpoints.genesis_slot(uuid.UUID(int=n)) for n in range(200)}
    assert slots == set(range(7))
    days = {checkpoints.day_index(datetime(2026, 11, 1, tzinfo=timezone.utc) + timedelta(days=d)) for d in range(7)}
    assert days == set(range(7))


def _assigned(path: Path, name: str):
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Assign) and [getattr(t, "id", None) for t in node.targets] == [name]:
            return ast.literal_eval(node.value)
    raise AssertionError(f"{name} is not assigned in {path.name}")


def test_the_isolation_probe_reads_every_posture_a_table():
    probe = _assigned(BACKEND / "app" / "proof.py", "ISOLATION_TABLES")
    roster = _assigned(BACKEND / "tests" / "integration" / "test_force_rls_posture_a.py", "POSTURE_A")
    assert sorted(probe) == sorted(roster), (sorted(set(roster) - set(probe)), sorted(set(probe) - set(roster)))
    assert "audit_logs" in probe and "proof_checks" in probe and "chain_checkpoints" in probe


def test_the_checks_and_their_order():
    from app import proof
    assert proof.CHECKS == ("chain", "anchor", "local_checks", "grading", "capture", "retention", "restore",
                            "isolation", "keys", "egress", "judge_payload", "deletion", "site_security",
                            "evidence_pack")
    # L56 · `egress` is a workspace check that judges records (Amendment 6, A6). L62 · `judge_payload` judges records,
    # `deletion` runs for every live workspace (like `keys`), `site_security` is the platform's. L63 · `evidence_pack`
    # runs for every live workspace, once a day, last.
    assert proof.WORKSPACE_CHECKS[-4:] == ("egress", "judge_payload", "deletion", "evidence_pack")
    assert proof.RECORD_CHECKS[-2:] == ("egress", "judge_payload") and "deletion" not in proof.RECORD_CHECKS
    assert set(proof.WORKSPACE_CHECKS) | set(proof.PLATFORM_CHECKS) == set(proof.CHECKS)
    assert proof.PLATFORM_CHECKS == ("retention", "restore", "isolation", "site_security")
    assert proof.RESULTS == ("pass", "fail", "not_run", "not_configured")
