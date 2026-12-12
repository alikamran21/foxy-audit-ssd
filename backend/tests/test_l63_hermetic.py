"""L63 · the evidence pack, the parts that need no database (f5-live-proof.md, section 10 and Amendment 13).

- The day digest's form, pinned on one fixed day (computed with plain `json` and `hashlib`, not with the code under
  test): a receipt's hash, a staff item's leaf, a list's root and the digest, so the verifier and the backend are held
  to one recipe.
- The verifier's canonical JSON is its own copy, held to `proof.canonical_json` over a shared corpus, and both copies
  of the verifier agree with `app.proof_digest` on every pinned value.
- A day closes at 01:00 UTC the next day; a list is past its retention when its day's start is older than its period
  (400 days; staff 365, by period alone).
- Check 16 is a workspace check, last, run for every live workspace, never a record check.
- The frozen old verifier answers a pack with an error, not a verdict (`VERIFY.txt` says so).
"""

from __future__ import annotations

import importlib.util
import io
import json
import subprocess
import sys
import zipfile
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1]
ROOT = BACKEND.parent
WS = "00000000-0000-0000-0000-000000000001"
DAY = date(2026, 11, 12)

RECEIPT = {"kind": "login_events", "day": "2026-11-12", "removed": 4, "period_days": 30,
           "cutoff": "2026-10-13T23:55:01Z", "purged_at": "2026-11-12T23:55:01Z"}
RECEIPT_HASH = "d9330b7709eaa5b60cc185ed29660f9f3d412feda2fff932df22a19bfff1278a"
STAFF_LEAF = "0f143be6407263a8785453ffafc8fa69d423164658b5d4b76fee3666bcad33ba"
STAFF_LEAF_UNCHAINED = "011b40562d3f567eb4bc53886720b72390ce92d5b915bb593b8c5ccc6ca593c8"
LISTS = {"results": ["aa" * 32, "bb" * 32], "platform": ["cc" * 32], "receipts": [RECEIPT_HASH], "staff": [STAFF_LEAF]}
ROOTS = {"results": "2ba3056e95d23c0c154eca683e330401c46e441d5074523e16349e29d7597a64",
         "platform": "6d77960cb94321f0d022a25ae3ea8744a9fd3a294626d459101a114fd7823200",
         "receipts": "e7ff203249282a469835d022440f66da97859f1d2bba43834c1a5d6f33cddede",
         "staff": "a78a6642850933584facc5df62b4e3c151e2deee386d43f1664c24ebf49c022a"}
EMPTY_ROOT = "4f53cda18c2baa0c0354bb5f9a3ecbe5ed12ab4d8e11ba873c2f11161202b945"
DIGEST_1 = "86eb4e08f97a4991c2dd1cee9c9934348b2270e7905044ba109f59197f75adb9"
DIGEST_2 = "ded1b9eb9b795d8c6bccbd1e57ec51a874b97499be447d48fa47d574c269078c"


def _verifier(path: Path):
    spec = importlib.util.spec_from_file_location(f"fv_{path.parent.name}", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


VERIFIERS = (ROOT / "verifier" / "foxy_verify.py", BACKEND / "app" / "bundled" / "foxy_verify.py")


def test_the_receipt_the_staff_leaf_the_roots_and_the_digest_are_pinned():
    from app import proof_digest as pd
    at = datetime(2026, 11, 12, 23, 55, 1, 734000, tzinfo=timezone.utc)                     # to the microsecond
    fields = pd.receipt_fields(kind="login_events", day=DAY, removed=4, period_days=30,
                               cutoff=at - timedelta(days=30), purged_at=at)
    assert fields == RECEIPT
    assert pd.receipt_hash(fields) == RECEIPT_HASH
    assert pd.staff_leaf(seq=7, action="org.plan.set", at=datetime(2026, 11, 12, 14, 3, 11, 120000, tzinfo=timezone.utc),
                         staff_chain_hash="dd" * 32) == STAFF_LEAF
    assert pd.staff_leaf(seq=None, action="org.plan.set", at="2026-11-12T14:03:11Z",
                         staff_chain_hash=None) == STAFF_LEAF_UNCHAINED
    assert {k: pd.list_root(v) for k, v in LISTS.items()} == ROOTS
    assert pd.list_root([]) == EMPTY_ROOT
    counts = {k: len(v) for k, v in LISTS.items()}
    assert pd.digest_of(workspace=WS, day=DAY, prev=None, roots=ROOTS, counts=counts) == DIGEST_1
    empty = {k: EMPTY_ROOT for k in pd.LISTS}
    assert pd.digest_of(workspace=WS, day=DAY + timedelta(days=1), prev=DIGEST_1, roots=empty,
                        counts={k: 0 for k in pd.LISTS}) == DIGEST_2
    assert pd.LISTS == ("results", "platform", "receipts", "staff") and pd.FORMAT == "foxy.proof_digest.v1"


@pytest.mark.parametrize("path", VERIFIERS, ids=("verifier", "bundled"))
def test_both_verifier_copies_compute_the_same_pinned_values(path):
    fv = _verifier(path)
    assert fv.pack_receipt_hash(RECEIPT) == RECEIPT_HASH
    assert fv.pack_staff_leaf({"seq": 7, "action": "org.plan.set", "at": "2026-11-12T14:03:11Z",
                               "staff_chain_hash": "dd" * 32}) == STAFF_LEAF
    assert {k: fv.pack_list_root(v) for k, v in LISTS.items()} == ROOTS
    assert fv.pack_digest(workspace=WS, day="2026-11-12", prev=None, roots=ROOTS,
                          counts={k: len(v) for k, v in LISTS.items()}) == DIGEST_1
    assert fv.PACK_FORMAT == "foxy.evidence_pack.v1" and fv.DIGEST_FORMAT == "foxy.proof_digest.v1"
    assert fv.PACK_RETENTION_DAYS == {"results": 400, "platform": 400, "receipts": 400, "staff": 365}


#: The shared corpus: what Live proof's evidence and the pack hold (text in any script, nesting, nulls, booleans,
#: big integers, empty containers), every one written one way.
CORPUS = (
    {}, [], None, True, 0, -1, 2 ** 63, "", "plain", "".join(map(chr, (0xFC, 0x6E, 0xEF, 0x4E2D, 0x1F98A))),
    {"b": 1, "a": [3, 2, 1], "c": {"z": None, "y": False}}, [{"k": "v"}, [], {}], {"quote": 'a"b\\c\n\t'},
    {"check": "chain", "workspace": WS, "evidence": {"tables": {"t": "clean"}, "n": 10 ** 18}},
)


@pytest.mark.parametrize("path", VERIFIERS, ids=("verifier", "bundled"))
def test_the_verifiers_canonical_json_is_held_to_the_backends(path):
    from app import proof
    fv = _verifier(path)
    for value in CORPUS:
        assert fv.canonical_json(value) == proof.canonical_json(value), value
    for bad in (1.5, {"x": 0.1}, [float("nan")], {1: "int key"}):
        with pytest.raises((TypeError, ValueError)):
            proof.canonical_json(bad)
        with pytest.raises((TypeError, ValueError)):
            fv.canonical_json(bad)


def test_a_day_closes_at_one_in_the_morning_utc_the_next_day():
    from app import proof_digest as pd
    t = lambda d, h, m=0: datetime(2026, 11, d, h, m, tzinfo=timezone.utc)                  # noqa: E731
    assert pd.last_closed_day(t(15, 0, 59)) == date(2026, 11, 13)
    assert pd.last_closed_day(t(15, 1, 0)) == date(2026, 11, 14)
    # the PC's session zone: 05:59 at +05:00 is 00:59 UTC, before the close
    assert pd.last_closed_day(datetime(2026, 11, 15, 5, 59, tzinfo=timezone(timedelta(hours=5)))) == date(2026, 11, 13)


def test_a_list_is_past_its_retention_by_its_days_start_and_its_period():
    from app import proof_digest as pd
    now = datetime(2026, 11, 15, 3, 0, tzinfo=timezone.utc)
    assert pd.RETENTION_DAYS == {"results": 400, "platform": 400, "receipts": 400, "staff": 365}
    for name, days in pd.RETENTION_DAYS.items():
        kept = (now - timedelta(days=days)).date() + timedelta(days=1)
        assert not pd.past_retention(name, kept, now), name
        assert pd.past_retention(name, kept - timedelta(days=1), now), name


def test_check_sixteen_is_a_workspace_check_last_and_never_a_record_check():
    from app import proof
    assert proof.CHECKS[-1] == "evidence_pack" and proof.WORKSPACE_CHECKS[-1] == "evidence_pack"
    assert "evidence_pack" not in proof.RECORD_CHECKS and "evidence_pack" not in proof.PLATFORM_CHECKS
    assert proof.PLAIN["evidence_pack"] == "Foxy's public verifier checks your evidence pack every night"
    assert proof.EVIDENCE_PACK_HOUR == 2 and proof.EVIDENCE_PACK_TIMEOUT_SECONDS == 120
    assert "check_evidence_pack" in proof.__all__


def test_publication_is_bounded_per_sweep():
    from app import proof_digest as pd
    assert pd.PUBLISH_PER_SWEEP == 20 and pd.PUBLISH_MARKER == "ops.proof_digest_publish"
    assert pd.PUBLISH_BUDGET_SECONDS == 300, "rework 1, 4: no publication starts 300 s after the sweep's first"


#: Rework 1, 5 (Amendment 15) · the staff actions every sealed day's staff root was made over, as `staff_access` said
#: at `175b79bf`. `day_leaves` seals the actions in `LISTED` as the code says at recompute time.
SEALED_LISTED = ("org.approve", "org.trial.extend", "org.plan.set", "org.suspend", "org.enable", "org.offboard",
                 "org.ip_allowlist.set", "org.key.revoke", "invoice.void", "grading.requeue", "anchor.reanchor",
                 "stripe.replay", "payment.replay", "data.edit.users", "data.edit.org_policies",
                 "data.edit.usage_daily", "data.delete.usage_daily")
SEALED_NOT_LISTED = ("alert.ack", "lead.status", "config.update", "broadcast.create", "announcement.deactivate",
                     "evaluation_campaign.create", "evaluation_campaign.revoke", "inbox.claim", "inbox.release",
                     "inbox.reply", "notifications.email_resend", "notifications.email_force_send",
                     "notifications.email_force_send_result", "data.edit.marketing_leads",
                     "data.delete.marketing_leads")
SEALED_NOT_LISTED_PREFIXES = ("staff.",)
_RESEAL = ("moving an action already in use into or out of staff_access.LISTED changes the recomputed staff root of "
           "every sealed day that holds one: check 16 fails and every publication is refused, for good. It needs a "
           "new digest format (foxy.proof_digest.v2), not an edit of the list. Adding a new action is harmless.")


def test_the_sealed_staff_membership_keeps_its_actions():
    from app import staff_access
    left = [a for a in SEALED_LISTED if a not in staff_access.LISTED]
    assert not left, f"{left} left LISTED: {_RESEAL}"
    came = [a for a in SEALED_NOT_LISTED if a in staff_access.LISTED]
    came += [a for a in staff_access.LISTED if a.startswith(SEALED_NOT_LISTED_PREFIXES)]
    assert not came, f"{came} came into LISTED: {_RESEAL}"


def _one_number(text: str, pattern: str, where: str) -> int:
    import re
    found = re.findall(pattern, text, re.M)
    assert len(found) == 1, (where, found)
    return int(found[0])


def test_the_staff_period_is_one_number_everywhere():
    """Rework 1, 5: staff actions are purged at `admin_actions_retention_days` and sealed and verified at 365 by
    period alone. A default that drifts lets the purge delete what the digests and the verifier still recompute."""
    from app import proof_digest as pd
    from app.config import Settings
    deploy = ROOT / "deploy"
    found = {
        "Settings.admin_actions_retention_days": Settings.model_fields["admin_actions_retention_days"].default,
        "deploy/.env.example": _one_number((deploy / ".env.example").read_text(encoding="utf-8"),
                                           r"^ADMIN_ACTIONS_RETENTION_DAYS=(\d+)\s*$", ".env.example"),
        "proof_digest.RETENTION_DAYS": pd.RETENTION_DAYS["staff"],
    }
    for compose in ("docker-compose.prod.yml", "docker-compose.dev2.yml"):
        found[f"deploy/{compose}"] = _one_number(
            (deploy / compose).read_text(encoding="utf-8"),
            r"ADMIN_ACTIONS_RETENTION_DAYS=\$\{ADMIN_ACTIONS_RETENTION_DAYS:-(\d+)\}", compose)
    for path in VERIFIERS:
        found[f"{path.relative_to(ROOT).as_posix()} PACK_RETENTION_DAYS"] = _verifier(path).PACK_RETENTION_DAYS["staff"]
    assert set(found.values()) == {365}, found


class _PurgeRecorder:
    """A session that runs nothing: each statement's params, by the table it deletes from."""

    def __init__(self):
        self.params: dict[str, dict] = {}

    def execute(self, statement, params=None):
        import re
        import types
        table = re.search(r"DELETE FROM (\w+)", str(statement)).group(1)
        self.params[table] = dict(params or {})
        return types.SimpleNamespace(rowcount=0, scalar_one=lambda: 0)

    def commit(self):
        pass


def test_every_lists_period_is_one_number_everywhere():
    """Rework 2, 4 (Amendment 16): rework 1's staff guard for the other three lists. Live proof's results, the
    platform's results and the deletion receipts are purged by the period `purge_proof_checks` is handed, which
    `run_once` hands as `usage.PROOF_CHECKS_KEEP_DAYS`, and sealed and verified at 400 by period alone. A purge period
    that drifts below the digests' deletes what they and the verifier still recompute. A guard."""
    import inspect
    from app import proof_digest as pd, usage
    db = _PurgeRecorder()
    usage.purge_proof_checks(db, 123)
    periods = {t: db.params[t]["d"] for t in ("proof_checks", "platform_proof_checks", "deletion_receipts")}
    assert set(periods.values()) == {123}, periods
    assert inspect.getsource(usage.run_once).count("purge_proof_checks(db, PROOF_CHECKS_KEEP_DAYS)") == 1
    found = {"usage.PROOF_CHECKS_KEEP_DAYS": usage.PROOF_CHECKS_KEEP_DAYS}
    for name in ("results", "platform", "receipts"):
        found[f"proof_digest.RETENTION_DAYS[{name}]"] = pd.RETENTION_DAYS[name]
        for path in VERIFIERS:
            found[f"{path.relative_to(ROOT).as_posix()} PACK_RETENTION_DAYS[{name}]"] = \
                _verifier(path).PACK_RETENTION_DAYS[name]
    assert set(found.values()) == {400}, found


def _tiny_pack() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("manifest.json", json.dumps({"format": "foxy.evidence_pack.v1"}))
        z.writestr("digests.json", json.dumps({"starting_point": None, "days": []}))
    return buf.getvalue()


def test_the_frozen_old_verifier_answers_a_pack_with_an_error_not_a_verdict(tmp_path):
    """Amendment 13, 7: `VERIFY.txt` says an older copy answers a pack with an error. Measured in Step 0: the copy
    production served before L63 raises reading the zip as text (a traceback, exit 1)."""
    from app import evidence_pack
    pack = tmp_path / "pack.zip"
    pack.write_bytes(_tiny_pack())
    old = BACKEND / "tests" / "integration" / "fixtures" / "prod_8e6a083_foxy_verify.py"
    r = subprocess.run([sys.executable, "-I", str(old), str(pack)], capture_output=True, text=True, timeout=60)
    assert r.returncode != 0 and "Traceback" in r.stderr and "[OK]" not in r.stdout, (r.returncode, r.stdout)
    assert "an older copy" in evidence_pack.VERIFY_TXT and "an error, not a verdict" in evidence_pack.VERIFY_TXT
    assert "python foxy_verify.py " + evidence_pack.FILENAME_EXAMPLE in evidence_pack.VERIFY_TXT


def test_the_record_of_processing_names_the_digests_and_the_exports_bound():
    """Section 10.4, 7: B11 names `proof_digests`. Amendment 14 (#670): B11 and A5 say the account export carries the
    last 30 days of Live proof results and the evidence pack the rest."""
    ropa = (ROOT / "docs" / "compliance" / "record-of-processing.md").read_text(encoding="utf-8")
    b11 = ropa[ropa.index("#### B11"):ropa.index("\n---", ropa.index("#### B11"))]
    a5 = ropa[ropa.index("#### A5"):ropa.index("####", ropa.index("#### A5") + 6)]
    assert "`proof_digests` (migration `0100`, L63)" in b11
    assert "the last 30 days of results" in b11 and "GET /v1/proof/evidence-pack" in b11
    assert "the last 30 days of Live proof results" in a5 and "evidence pack" in a5
