"""L54 · Live proof: the proof job and its fourteen checks (foxy-extras `plans/features-2027/f5-live-proof.md`, Amendment
1; L62, section 8 and Amendment 10; L63, section 10 and Amendment 13).

Every hour (`PASS_EVERY_SECONDS`, the worker's `foxy-proof` thread) one pass seals each live workspace's closed days
(`proof_digest.make_digests`, first, so check 16 in the same pass reads them), then runs four platform checks and, for
each live workspace, ten workspace checks, and records each result in `platform_proof_checks` or `proof_checks`:

  1 chain         the workspace's chain recomputes: from its newest trusted checkpoint, and from genesis on its slot
                  day each week (`app.checkpoints`); a pass leaves a checkpoint at the head
  2 anchor        the oldest record no confirmed anchor covers is younger than the grace the anchoring stall signal
                  uses (`anchor._stall_grace_seconds`), and the newest confirmed root is the stored hash at its seq
  3 local_checks  every blocked, redacted or response_blocked record carries `decision` and rules, every record with
                  rules carries its ruleset, and every record made under `block` or `redact` (SDK 1.21.0's
                  `guard_mode`, L56) carries its decision
  4 grading       nothing waits for its grade longer than an hour, and no grade is left failed
  5 capture       the SDK's client sequences have no gap and no duplicate (`evidence_coverage`)
  6 retention     every purge step succeeded in the last 48 hours (`usage._step`'s markers)
  7 restore       the restore drill's marker is younger than 35 days
  8 isolation     a probe under the confined role, scoped to a workspace that owns nothing, reads no row of any
                  posture-A table, while each holds rows of some workspace
  9 keys          every stored secret of the workspace opens with the first key of the KEK (`rewrap_secrets`)
 11 egress        L56 · every record of the last 7 days says the SDK checked it for the AI's text before sending it,
                  and none reported a record the check stopped (Amendment 6, A6). (Section 3's 10, staff access, is a
                  list, not a check.)
 12 judge_payload L62 · every grading of the last 7 days handed to an AI judge held only the allowed fields, counted by
                  the worker at its one boundary before any judge (`worker._count_handing`)
 13 deletion      L62 · no row of the workspace is kept past its period plus 48 hours, per kind of row a purge
                  removes (the purges also leave a receipt per workspace, `deletion_receipts`, shown as a list)
 15 site_security L62 · each page `SITE_CHECK_URLS` names serves the five security headers over a certificate that
                  verifies and has 14 days or more left (D10.1: where people sign in and pay). (Section 3's 14, service,
                  is record speed, a list: D9.2.)
 16 evidence_pack L63 · once a day, on the first pass after 02:00 UTC (others record nothing for it), the workspace's
                  evidence pack of the days kept, checked by the bundled verifier in a subprocess (`DAILY_CHECKS`)

A result is `pass`, `fail`, `not_run` or `not_configured`, never `pass` before the check ran. `not_run` says the check
could not decide: it raised (recorded with the exception's type only, no period), or it ran and found nothing it may
judge yet, recorded with its period and evidence (`isolation` with no ledger rows anywhere; `retention` while a purge
step has never been recorded, for the first 48 hours of results only, L55 #671). A workspace without records gets
only `keys`, `deletion` and (once a day) `evidence_pack`. The evidence holds
the numbers each check judged by (counts, seqs, times, table names), never a record's content, a key, a ciphertext or a
key id, and on the platform never a workspace. `evidence_hash` is SHA-256 of one canonical form (`evidence_hash`), so a
verifier recomputes it from `GET /v1/proof` or the account export. After each pass a check that fails anywhere alerts
staff once per set of failures (`alert_failures`).
"""

from __future__ import annotations

import hashlib
import http.client
import json
import logging
import os
import re
import ssl
import subprocess
import sys
import tempfile
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlsplit

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from . import checkpoints
from .config import Settings, get_settings
from .models import AuditLog, Organization, PlatformConfig, PlatformProofCheck, ProofCheck

log = logging.getLogger("foxy.proof")

#: The fourteen checks, in the order `GET /v1/proof` answers them (f5-live-proof.md, section 3; L56 added `egress`, L62
#: `judge_payload`, `deletion` and `site_security`, L63 `evidence_pack`, each last).
CHECKS = ("chain", "anchor", "local_checks", "grading", "capture", "retention", "restore", "isolation", "keys",
          "egress", "judge_payload", "deletion", "site_security", "evidence_pack")
WORKSPACE_CHECKS = ("chain", "anchor", "local_checks", "grading", "capture", "keys", "egress", "judge_payload",
                    "deletion", "evidence_pack")
#: `site_security` last: it reads no database before its requests, so no transaction is open across them.
PLATFORM_CHECKS = ("retention", "restore", "isolation", "site_security")
#: The workspace checks that judge records: not run for a workspace that holds none.
RECORD_CHECKS = ("chain", "anchor", "local_checks", "grading", "capture", "egress", "judge_payload")
RESULTS = ("pass", "fail", "not_run", "not_configured")
#: L55 · each check's promise in plain words (section 3), worded for any reader: the workspace, or whoever it shares
#: its proof with. The public page and the Passport read these; the dashboard's copy is held to them by a test.
PLAIN = {
    "chain": "Records cannot be changed without it showing",
    "anchor": "The chain is sealed publicly on time",
    "local_checks": "Calls under block or redact were checked locally",
    "grading": "Every record was graded",
    "capture": "No record was lost on the way",
    "retention": "Old data is removed on schedule",
    "restore": "Backups restore",
    "isolation": "No other customer can read this workspace's data",
    "keys": "Stored AI provider keys are encrypted",
    "egress": "Each record was checked for your AI's text before it was sent",
    "judge_payload": "The AI judge was given only the allowed fields",
    "deletion": "Nothing of this workspace is kept past its time",
    "site_security": "The sites where you sign in and pay are served securely",
    "evidence_pack": "Foxy's public verifier checks your evidence pack every night",
}
#: L63 · the checks recorded once a day, not every hour (Amendment 13: their line on each surface says so).
DAILY_CHECKS = ("evidence_pack",)
#: L63 · check 16 runs on the first pass at or after this hour (UTC) each day, after the 01:00 close has been sealed.
EVIDENCE_PACK_HOUR = 2
#: L63 · the bundled verifier's run on the pack is stopped after this long (Amendment 13, 3).
EVIDENCE_PACK_TIMEOUT_SECONDS = 120
#: L55 · each result in words.
RESULT_WORDS = {"pass": "Passed", "fail": "Failed", "not_run": "Not checked yet", "not_configured": "Not set up here"}

PASS_EVERY_SECONDS = 3600
GRADING_WAIT = timedelta(hours=1)
RETENTION_WINDOW = timedelta(hours=48)
RESTORE_INTERVAL_DAYS = 35
#: Written by the owner's monthly drill next to the backups (`<BACKUP_DIR>/restore-drill-latest.txt`): its pass line,
#: `<UTC time> passed <dump name> <sha256 prefix>`.
RESTORE_MARKER = "restore-drill-latest.txt"
_RESTORE_LINE = re.compile(r"(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z) passed (foxy_[\w.-]+) ([0-9a-f]{16})")
#: After a recompute from genesis in this process, a workspace with no trusted checkpoint waits this long for the
#: next one (a broken chain is not recomputed in full every hour).
GENESIS_RETRY = timedelta(hours=24)
ENFORCEMENT_EVENT_TYPES = ("blocked", "redacted", "response_blocked")
#: L55 (#671, 3) · the rules `local_checks` fails on, named in its evidence: an acted record without its decision, an
#: acted record without its rules. A rule without its ruleset is counted, not judged.
LOCAL_CHECKS_JUDGED = ("acted_without_decision", "acted_without_rules", "guarded_without_decision")
#: L56 · the modes under which the SDK checks a prompt locally (`guard_mode`), and so must record a decision.
GUARDED_MODES = ("block", "redact")
#: L56 · check 11 reads the records of this window, ending at the pass (Amendment 6, A6).
EGRESS_WINDOW = timedelta(days=7)
#: The posture-A tables, held equal to `tests/integration/test_force_rls_posture_a.py`'s `POSTURE_A` by
#: `tests/test_l54_proof_hermetic.py`. Written out, not read from the catalog: a table that lost its policy would
#: drop out of a catalog read.
ISOLATION_TABLES = (
    "account_actions", "ai_systems", "audit_events", "audit_logs", "chain_anchors", "chain_checkpoints",
    "deletion_receipts", "export_jobs", "handoff_refusals", "human_reviews", "invoices", "judge_payload_daily",
    "known_devices", "notifications", "org_policies", "org_sequences", "profile_versions", "proof_checks",
    "proof_digests", "sso_connections", "terms_acceptances", "usage_daily", "user_sessions",
    "verification_codes", "webhook_subscriptions",
)
#: platform_config markers, one per check, holding the set of failures last alerted on.
FAIL_MARKER_PREFIX = "ops.proof_fail."

#: This process's last recompute from genesis per workspace (str id -> time). Process memory on purpose: the weekly
#: recompute must not be postponable by anything written to the database.
_GENESIS_DONE: dict[str, datetime] = {}


@dataclass
class Outcome:
    result: str
    evidence: dict
    period_start: datetime | None = None
    period_end: datetime | None = None


# ── the canonical form (Amendment 1, A) ──────────────────────────────────────────────────────────────────────────

def canonical_time(value) -> str | None:
    """A time as UTC ISO 8601 to the second with `Z`: from an aware datetime, or from its ISO text. Refuses a time
    without a zone and a sub-second one, so no time is silently rounded into a different hash."""
    if value is None:
        return None
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if not isinstance(value, datetime):
        raise TypeError(f"{type(value).__name__} is not a time")
    if value.tzinfo is None:
        raise ValueError("a time without a zone names no instant")
    if value.microsecond:
        raise ValueError("canonical times are to the second")
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _plain(value) -> None:
    """Refuse anything canonical JSON would not write one way: floats, and every type JSON does not have."""
    if value is None or isinstance(value, (bool, int, str)):
        return
    if isinstance(value, float):
        raise TypeError("no floats in canonical evidence")
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise TypeError("canonical keys are text")
            _plain(v)
        return
    if isinstance(value, (list, tuple)):
        for v in value:
            _plain(v)
        return
    raise TypeError(f"{type(value).__name__} is not canonical JSON")


def canonical_json(obj) -> str:
    """Sorted keys, separators `,` and `:`, UTF-8 text without ASCII escaping, no floats."""
    _plain(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def evidence_hash(*, check: str, org_id, result: str, ran_at, period_start, period_end, evidence) -> str:
    """SHA-256 (hex) of the canonical JSON of the check, the workspace (None for a platform check), the result, the
    three times and the evidence."""
    doc = {"check": check, "workspace": None if org_id is None else str(org_id), "result": result,
           "ran_at": canonical_time(ran_at), "period_start": canonical_time(period_start),
           "period_end": canonical_time(period_end), "evidence": evidence}
    return hashlib.sha256(canonical_json(doc).encode("utf-8")).hexdigest()


def _second(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.replace(microsecond=0)


def shown_time(value: datetime | None) -> str | None:
    """A time as Live proof shows it: to the second, UTC (a zoneless time is read as UTC), canonical; None stays None.
    The evidence, `GET /v1/proof` and the account export all take times through it (rework 1, R6), so a row whose
    time is not to the second, written by anything but the proof job, is shown the one way, never refused."""
    return canonical_time(_second(value))


# ── 1 · chain ─────────────────────────────────────────────────────────────────────────────────────────────────────

def _head_seq(db: Session, org_id) -> int:
    return db.execute(select(AuditLog.seq).where(AuditLog.org_id == org_id)
                      .order_by(AuditLog.seq.desc()).limit(1)).scalar() or 0


def check_chain(db: Session, org_id, settings: Settings, now: datetime) -> Outcome | None:
    """None when the workspace has no records, or when its last recompute from genesis in this process failed less
    than `GENESIS_RETRY` ago and no checkpoint is trusted (nothing is recorded; its last result stands)."""
    now = _second(now)
    head = _head_seq(db, org_id)
    if head == 0:
        return None
    start = checkpoints.trusted_checkpoint(db, org_id, now=now)
    last = _GENESIS_DONE.get(str(org_id))
    reason = None
    if start is None:
        if last is not None and now - last < GENESIS_RETRY:
            return None
        reason = "no_trusted_checkpoint"
    elif checkpoints.day_index(now) == checkpoints.genesis_slot(org_id) and (last is None or last.date() != now.date()):
        reason = "weekly_slot"
    elif now - checkpoints._aware(start.genesis_at) >= timedelta(days=checkpoints.GENESIS_EVERY_DAYS):
        reason = "lineage_older_than_a_week"
    if reason is not None:
        return _from_genesis(db, org_id, head, now, reason)
    return _from_checkpoint(db, org_id, start, head, now)


def _chain_evidence(*, method, reason, head, from_seq, walk_or_none, recomputed_from_genesis_at, expect,
                    first_broken_seq=None, detail=None, rows=None, to_seq=None) -> dict:
    w = walk_or_none
    kinds = [k for entries in expect.values() for k, _h in entries]
    return {"method": method, "reason": reason, "head_seq": head, "from_seq": from_seq,
            "to_seq": to_seq if to_seq is not None else (w.last_seq if w else from_seq),
            "rows_recomputed": rows if rows is not None else (w.rows if w else 0),
            "first_broken_seq": first_broken_seq if w is None else w.at,
            "detail": detail if w is None else w.detail,
            "recomputed_from_genesis_at": recomputed_from_genesis_at,
            "checkpoints_compared": kinds.count("checkpoint"), "anchors_compared": kinds.count("anchor")}


def _from_genesis(db: Session, org_id, head: int, now: datetime, reason: str) -> Outcome:
    """Trust nothing: recompute every row, comparing every checkpoint (retired ones too) and every confirmed anchor
    root on the way. A failure retires every checkpoint of the workspace; a pass starts a new lineage at the head."""
    expect = checkpoints.expectations(db, org_id, head)
    w = checkpoints.walk(db, org_id, upto_seq=head, expect=expect)
    _GENESIS_DONE[str(org_id)] = now
    evidence = _chain_evidence(method="genesis", reason=reason, head=head, from_seq=0, walk_or_none=w,
                               recomputed_from_genesis_at=shown_time(now), expect=expect)
    if not w.ok:
        checkpoints.retire(db, org_id, now)
        return Outcome("fail", evidence)
    checkpoints.add(db, org_id, lineage_id=uuid.uuid4(), seq=w.last_seq, chain_hash=w.last_hash, method="genesis",
                    from_seq=0, rows_recomputed=w.rows, genesis_at=now, now=now)
    return Outcome("pass", evidence)


def _from_checkpoint(db: Session, org_id, start, head: int, now: datetime) -> Outcome:
    genesis_at = shown_time(start.genesis_at)
    if checkpoints.stored_hash(db, org_id, start.seq) != start.chain_hash:
        return Outcome("fail", _chain_evidence(
            method="checkpoint", reason=None, head=head, from_seq=start.seq, walk_or_none=None,
            recomputed_from_genesis_at=genesis_at, expect={}, first_broken_seq=start.seq, rows=0, to_seq=start.seq,
            detail=f"the stored hash at seq {start.seq} differs from the checkpoint made there: a change at or "
                   f"before seq {start.seq}"))
    expect = checkpoints.expectations(db, org_id, head, after_seq=start.seq)
    w = checkpoints.walk(db, org_id, after_seq=start.seq, prev_hash=start.chain_hash, upto_seq=head, expect=expect)
    evidence = _chain_evidence(method="checkpoint", reason=None, head=head, from_seq=start.seq, walk_or_none=w,
                               recomputed_from_genesis_at=genesis_at, expect=expect)
    if not w.ok:
        return Outcome("fail", evidence)
    if w.last_seq > start.seq:
        checkpoints.add(db, org_id, lineage_id=start.lineage_id, seq=w.last_seq, chain_hash=w.last_hash,
                        method="checkpoint", from_seq=start.seq, rows_recomputed=w.rows,
                        genesis_at=start.genesis_at, now=now)
    return Outcome("pass", evidence)


# ── 2 · anchor ────────────────────────────────────────────────────────────────────────────────────────────────────

def check_anchor(db: Session, org_id, settings: Settings, now: datetime) -> Outcome:
    """`not_configured` with anchoring off or the `stub` provider (a stub is not a public seal). Otherwise the oldest
    record above the highest confirmed anchor must be younger than the stall grace, so an idle workspace whose
    records are all anchored passes however old its anchor; and the newest confirmed root must be the stored hash
    at its seq."""
    from .anchor import _stall_grace_seconds, latest_confirmed_anchor
    now = _second(now)
    if not settings.anchor_enabled or settings.anchor_provider == "stub":
        return Outcome("not_configured", {"anchoring": "on" if settings.anchor_enabled else "off",
                                          "provider": settings.anchor_provider})
    tier = db.execute(select(Organization.plan_tier).where(Organization.id == org_id)).scalar()
    grace = int(_stall_grace_seconds(settings, tier))
    covered = db.execute(text("SELECT max(last_seq) FROM chain_anchors WHERE org_id = :o AND status = 'confirmed'"),
                         {"o": org_id}).scalar()
    oldest = db.execute(text("SELECT seq, created_at FROM audit_logs WHERE org_id = :o AND seq > :c "
                             "ORDER BY seq LIMIT 1"), {"o": org_id, "c": covered or 0}).first()
    age = int((now - checkpoints._aware(oldest[1])).total_seconds()) if oldest else None
    newest = latest_confirmed_anchor(db, org_id)
    matches = None
    if newest is not None:
        matches = checkpoints.stored_hash(db, org_id, newest.last_seq) == newest.root_hash
    on_time = age is None or age <= grace
    evidence = {"anchoring": "on", "provider": settings.anchor_provider, "head_seq": _head_seq(db, org_id),
                "covered_to_seq": covered, "newest_confirmed_anchor_seq": newest.last_seq if newest else None,
                "newest_confirmed_anchor_at": shown_time(newest.anchored_at) if newest else None,
                "root_matches_stored": matches, "oldest_unanchored_seq": oldest[0] if oldest else None,
                "oldest_unanchored_age_seconds": age, "grace_seconds": grace}
    result = "pass" if on_time and matches is not False else "fail"
    return Outcome(result, evidence, now - timedelta(seconds=grace), now)


# ── 3 · local_checks ──────────────────────────────────────────────────────────────────────────────────────────────

_LOCAL_SQL = text("""
    WITH r AS (
        SELECT seq, event_type, coalesce(event_metadata, '{}'::jsonb) AS m,
               CASE WHEN jsonb_typeof(event_metadata->'policy_rules') = 'array'
                    THEN jsonb_array_length(event_metadata->'policy_rules') ELSE 0 END AS rules
          FROM audit_logs WHERE org_id = :o)
    SELECT count(*) AS records,
           count(*) FILTER (WHERE event_type = ANY(:acted) OR m->>'decision' IS NOT NULL OR rules > 0
                            OR m->>'guard_mode' = ANY(:guarded)) AS shown,
           count(*) FILTER (WHERE event_type = ANY(:acted)) AS acted,
           count(*) FILTER (WHERE rules > 0) AS with_rules,
           count(*) FILTER (WHERE event_type = ANY(:acted) AND m->>'decision' IS NULL) AS acted_without_decision,
           max(seq) FILTER (WHERE event_type = ANY(:acted) AND m->>'decision' IS NULL)
               AS acted_without_decision_newest_seq,
           count(*) FILTER (WHERE event_type = ANY(:acted) AND rules = 0) AS acted_without_rules,
           max(seq) FILTER (WHERE event_type = ANY(:acted) AND rules = 0) AS acted_without_rules_newest_seq,
           count(*) FILTER (WHERE rules > 0 AND (m->>'ruleset_version' IS NULL OR m->>'ruleset_hash' IS NULL))
               AS rules_without_ruleset,
           max(seq) FILTER (WHERE rules > 0 AND (m->>'ruleset_version' IS NULL OR m->>'ruleset_hash' IS NULL))
               AS rules_without_ruleset_newest_seq,
           count(*) FILTER (WHERE m ? 'guard_mode') AS with_mode,
           count(*) FILTER (WHERE m->>'guard_mode' = ANY(:guarded)) AS guarded,
           count(*) FILTER (WHERE NOT (m ? 'guard_mode')) AS without_mode,
           count(*) FILTER (WHERE m->>'guard_mode' = ANY(:guarded) AND m->>'decision' IS NULL)
               AS guarded_without_decision,
           max(seq) FILTER (WHERE m->>'guard_mode' = ANY(:guarded) AND m->>'decision' IS NULL)
               AS guarded_without_decision_newest_seq
      FROM r
""")


def check_local_checks(db: Session, org_id, settings: Settings, now: datetime) -> Outcome:
    """Over every record (Amendment 1, 4). `not_configured` when no record shows a local check (no acted event
    type, no decision, no rules, no record made under `block` or `redact`).

    Fails on an acted record without its decision or without its rules, and (L56, Amendment 6, A7) on a record SDK
    1.21.0 says it made under `block` or `redact` (`guard_mode`) without its decision, which only a defect can
    leave (`LOCAL_CHECKS_JUDGED`, named in the evidence as `judged`). The evidence counts the records that state
    their mode, the guarded ones, and those without one (an older SDK, or a direct `log_interaction`). A rule without its ruleset is counted, not judged (rework 1, R1): `sdk/README.md` names
    several live causes and nothing on the record tells them apart. L55 (#671, 3) · the evidence states no SDK
    version: a date claim the SDK removed would be hashed into every stored result."""
    row = dict(db.execute(_LOCAL_SQL, {"o": org_id, "acted": list(ENFORCEMENT_EVENT_TYPES),
                                       "guarded": list(GUARDED_MODES)}).one()._mapping)
    evidence = {k: (int(v) if v is not None else None) for k, v in row.items()}
    evidence.update(covers=list(ENFORCEMENT_EVENT_TYPES) + ["policy_rules", "guard_mode"],
                    judged=list(LOCAL_CHECKS_JUDGED))
    if not row["shown"]:
        return Outcome("not_configured", evidence)
    bad = row["acted_without_decision"] or row["acted_without_rules"] or row["guarded_without_decision"]
    return Outcome("fail" if bad else "pass", evidence)


# ── 4 · grading ───────────────────────────────────────────────────────────────────────────────────────────────────

_GRADING_SQL = text("""
    SELECT count(*) AS records,
           count(*) FILTER (WHERE grading_status = 'graded') AS graded,
           count(*) FILTER (WHERE grading_status IN ('pending', 'in_progress')) AS pending,
           count(*) FILTER (WHERE grading_status IN ('pending', 'in_progress') AND created_at < :cut)
               AS pending_over_an_hour,
           count(*) FILTER (WHERE grading_status = 'failed') AS failed
      FROM audit_logs WHERE org_id = :o
""")


def check_grading(db: Session, org_id, settings: Settings, now: datetime) -> Outcome:
    """Nothing pending or in progress for longer than an hour, and nothing left `failed` (a staff requeue puts a
    failed record back to pending, `admin_grading.requeue_dead_letter`)."""
    now = _second(now)
    row = dict(db.execute(_GRADING_SQL, {"o": org_id, "cut": now - GRADING_WAIT}).one()._mapping)
    evidence = {k: int(v) for k, v in row.items()} | {"wait_limit_seconds": int(GRADING_WAIT.total_seconds())}
    bad = row["pending_over_an_hour"] or row["failed"]
    return Outcome("fail" if bad else "pass", evidence)


# ── 5 · capture ───────────────────────────────────────────────────────────────────────────────────────────────────

def check_capture(db: Session, org_id, settings: Settings, now: datetime) -> Outcome:
    """The coverage report's gaps and duplicate client sequences. `not_configured` when no record carries a client
    sequence; records without one are counted, not judged."""
    from .evidence_coverage import calculate_capture_coverage
    report = calculate_capture_coverage(db, org_id, limit=1, chain_verified=None, chain_detail="not checked here")
    evidence = {"total_events": report.total_events, "identified_events": report.identified_events,
                "events_without_client_identity": report.events_without_client_identity,
                "instrumented_clients": report.instrumented_clients,
                "clients_with_anomalies": report.clients_with_anomalies, "missing_events": report.missing_events,
                "duplicate_client_sequences": report.duplicate_client_sequences}
    if not report.identified_events:
        return Outcome("not_configured", evidence)
    bad = report.missing_events or report.duplicate_client_sequences
    return Outcome("fail" if bad else "pass", evidence)


# ── 11 · egress ───────────────────────────────────────────────────────────────────────────────────────────────────

#: Rework 2 (R12) · the tag `foxy doctor` puts on its test record (sdk/src/foxy_audit/cli.py), which it posts without
#: the marks: check 11 leaves those records out and counts them as `doctor_records`.
DOCTOR_TAG = "foxy_doctor"

_EGRESS_SQL = text("""
    WITH w AS (SELECT seq, policy_tag, coalesce(event_metadata, '{}'::jsonb) AS m FROM audit_logs
                WHERE org_id = :o AND created_at > :start AND created_at <= :end),
         r AS (SELECT seq, m FROM w WHERE policy_tag IS DISTINCT FROM :doctor)
    SELECT count(*) AS records,
           count(*) FILTER (WHERE m ? 'egress_checked') AS checked,
           count(*) FILTER (WHERE m->>'egress_checked' = 'compared') AS compared,
           count(*) FILTER (WHERE m->>'egress_checked' = 'nothing_to_compare') AS nothing_to_compare,
           coalesce(sum(CASE WHEN jsonb_typeof(m->'egress_stopped') = 'number'
                             THEN (m->>'egress_stopped')::numeric ELSE 0 END), 0) AS stopped,
           count(*) FILTER (WHERE jsonb_typeof(m->'egress_stopped') = 'number') AS records_with_stops,
           max(seq) FILTER (WHERE jsonb_typeof(m->'egress_stopped') = 'number') AS newest_stop_seq,
           (SELECT count(*) FROM w WHERE policy_tag = :doctor) AS doctor_records
      FROM r
""")


def check_egress(db: Session, org_id, settings: Settings, now: datetime) -> Outcome:
    """L56 · check 11 (Amendment 6, A6): the records of the last 7 days (`EGRESS_WINDOW`, the result's period), read
    from what SDK 1.21.0 puts on each: `egress_checked`, and on the first record sent after a stop, `egress_stopped`.

    In order: any stop reported in the period is `fail` (the sum, the records that carried a count, the newest such
    seq); no record in the period is `not_run`; a record without the mark (an older SDK, anywhere) is
    `not_configured`, so `pass` means every record of the period was checked; otherwise `pass`. Numbers only: the
    check reads the marks, never a record's content. Rework 2 (R12): `foxy doctor`'s test records (`DOCTOR_TAG`,
    sent without the marks) are left out of all of it and counted as `doctor_records`."""
    now = _second(now)
    start = now - EGRESS_WINDOW
    row = dict(db.execute(_EGRESS_SQL, {"o": org_id, "start": start, "end": now,
                                        "doctor": DOCTOR_TAG}).one()._mapping)
    evidence = {k: (int(v) if v is not None else None) for k, v in row.items()}
    evidence.update(unchecked=evidence["records"] - evidence["checked"],
                    window_days=int(EGRESS_WINDOW.total_seconds() // 86400))
    if evidence["stopped"]:
        result = "fail"
    elif not evidence["records"]:
        result = "not_run"
    elif evidence["unchecked"]:
        result = "not_configured"
    else:
        result = "pass"
    return Outcome(result, evidence, period_start=start, period_end=now)


# ── 9 · keys ──────────────────────────────────────────────────────────────────────────────────────────────────────

def check_keys(db: Session, org_id, settings: Settings, now: datetime) -> Outcome:
    """Every stored secret of the workspace (the five KEK columns, `rewrap_secrets.COLUMNS`) opens with the first key.
    In its own session, scoped to the workspace as the confined role like the rewrap, rolled back. Counts per column
    and outcome, and how many keys the process holds; never a value, a ciphertext or a key id."""
    from . import rewrap_secrets
    from .auth import _scope_org
    from .crypto_secrets import encryption_status, key_ids
    from .db import SessionLocal
    state = encryption_status()
    own = SessionLocal()
    try:
        _scope_org(own, org_id)
        if state != "ok":
            stored = rewrap_secrets.stored_counts(own, org_id)
            columns = {name: {rewrap_secrets.UNREADABLE: n} for name, n in stored.items()}
        else:
            columns, _named = rewrap_secrets.scan_workspace(own, org_id)
    finally:
        own.rollback()
        own.close()
    total = sum(n for tally in columns.values() for n in tally.values())
    evidence = {"kek": state, "keys_held": len(key_ids()) if state == "ok" else 0, "stored": total,
                "columns": columns}
    if total == 0:
        return Outcome("not_configured", evidence)
    bad = sum(n for tally in columns.values() for k, n in tally.items() if k != rewrap_secrets.PRIMARY)
    return Outcome("fail" if bad else "pass", evidence)


# ── 12 · judge_payload ────────────────────────────────────────────────────────────────────────────────────────────

#: L62 · check 12 reads the counts of this many UTC days, today included (Amendment 10, 3; rework 1, Amendment 11, 7).
JUDGE_PAYLOAD_WINDOW = timedelta(days=7)
#: The lists every handed field is held to (`worker._unlisted_handed`), named in the evidence.
JUDGE_PAYLOAD_LISTS = ("judge.content_blind_meta safe_keys", "judge.SAFE_EVENT_METADATA", "worker.HISTORY_KEYS",
                       "policy_snapshot.JUDGE_POLICY_KEYS")
#: What the count does not see, and why that is held another way.
JUDGE_PAYLOAD_FIXED = ("qwen_judge prior-review answer: fixed by code (_PRIOR_REVIEW_COUNTS and the record's own tag), "
                       "not counted",)

_JUDGE_COUNTS_SQL = text("""
    SELECT coalesce(sum(handed), 0) AS handed, coalesce(sum(unlisted), 0) AS unlisted,
           max(newest_unlisted_seq) AS newest_unlisted_seq, coalesce(sum(never_sent), 0) AS never_sent
      FROM judge_payload_daily WHERE org_id = :o AND day >= :first AND day <= :last
""")
#: Rework 2 (Amendment 12, 2) · the `evaluator_unavailable_reason`s a rules grading stores when no AI judge could be
#: called, so nothing was handed: `judge_routing`'s problems, a provider's own missing key, and a routing word that
#: selects no judge (ending in ":", a prefix the word follows). Any other stored reason is an exception's type name: a
#: call was made and failed, so the metadata was handed. Held to the code by `test_l62_proof_hermetic.py`. The stored
#: reason is one label: `judge.combine` returns the first verdict whole when no judge answered.
NO_CALL_REASONS = ("no_byok_key", "byok_encryption_unavailable", "byok_key_undecryptable", "no_api_key",
                   "no_dispatchable_judge:")

#: A judge's grading in the period from before the count began. Enforcement rows are never sent to a judge; a rules
#: grading whose stored reason is one of `NO_CALL_REASONS` was handed to none (rework 2).
_GRADED_BEFORE_COUNT_SQL = text("""
    SELECT count(*) FROM audit_logs
     WHERE org_id = :o AND grading_status = 'graded' AND graded_at >= :start AND graded_at <= :end
       AND (event_type IS NULL OR NOT (event_type = ANY(:acted)))
       AND (CAST(:began AS timestamptz) IS NULL OR graded_at < CAST(:began AS timestamptz))
       AND NOT (coalesce(gemini_verdict->>'graded_by', '') = 'rules'
                AND EXISTS (SELECT 1 FROM unnest(CAST(:nocall AS text[])) AS n(reason)
                             WHERE gemini_verdict->>'evaluator_unavailable_reason' = n.reason
                                OR (right(n.reason, 1) = ':' AND left(gemini_verdict->>'evaluator_unavailable_reason',
                                                                      length(n.reason)) = n.reason)))
""")


def check_judge_payload(db: Session, org_id, settings: Settings, now: datetime) -> Outcome:
    """L62 · check 12 (Amendment 10, 1 and 3): the counts the worker took at its one boundary before any judge, over
    the UTC days of the last 7 (`JUDGE_PAYLOAD_WINDOW`). The unit is a handing: a row graded twice is two.

    In order: any handing that held a field outside the lists is `fail` (the count and the newest such seq); a
    grading in the period by a judge from before the count began (`worker.JUDGE_COUNT_BEGAN_MARKER`) is
    `not_configured` (rework 2: a rules grading made because no judge could be called, `NO_CALL_REASONS`, is not
    one); nothing handed in the period is `not_run`; otherwise `pass`. Enforcement rows, never sent to a
    judge, are counted as `never_sent`. Counts only, never a field's name or value. The check proves what was handed
    matched the lists; what the lists allow is held by the tests of `judge.content_blind_meta`."""
    from .platform_config import get_marker
    from .worker import JUDGE_COUNT_BEGAN_MARKER
    now = _second(now)
    # Rework 1 (Amendment 11, 7) · 7 UTC days, today the seventh: `(now - 7 days).date()` to today was eight.
    first_day = now.astimezone(timezone.utc).date() - (JUDGE_PAYLOAD_WINDOW - timedelta(days=1))
    start = datetime(first_day.year, first_day.month, first_day.day, tzinfo=timezone.utc)
    row = dict(db.execute(_JUDGE_COUNTS_SQL, {"o": org_id, "first": first_day,
                                              "last": now.astimezone(timezone.utc).date()}).one()._mapping)
    began = _parse(get_marker(db, JUDGE_COUNT_BEGAN_MARKER))
    before = db.execute(_GRADED_BEFORE_COUNT_SQL, {"o": org_id, "start": start, "end": now, "began": began,
                                                   "acted": list(ENFORCEMENT_EVENT_TYPES),
                                                   "nocall": list(NO_CALL_REASONS)}).scalar_one()
    evidence = {k: (int(v) if v is not None else None) for k, v in row.items()}
    evidence.update(graded_before_count=int(before), count_began_at=shown_time(began), unit="handing",
                    window_days=int(JUDGE_PAYLOAD_WINDOW.total_seconds() // 86400),
                    lists=list(JUDGE_PAYLOAD_LISTS), covers=["handed"] + list(JUDGE_PAYLOAD_FIXED))
    if evidence["unlisted"]:
        result = "fail"
    elif evidence["graded_before_count"]:
        result = "not_configured"
    elif not evidence["handed"]:
        result = "not_run"
    else:
        result = "pass"
    return Outcome(result, evidence, period_start=start, period_end=now)


# ── 13 · deletion ─────────────────────────────────────────────────────────────────────────────────────────────────

#: L62 · a row is past its time once it is older than its period plus this grace (the purges run every few minutes;
#: `retention` already fails when one has not succeeded in 48 hours).
DELETION_GRACE = RETENTION_WINDOW

#: Per kind, the rows of one workspace a purge removes once older than their period: the count and the oldest time.
_DELETION_SQL = {
    "login_events": "SELECT count(*), min(created_at) FROM login_events WHERE org_id = :o AND created_at < :cut",
    "dead_sessions": ("SELECT count(*), min(LEAST(revoked_at, expires_at)) FROM user_sessions WHERE org_id = :o "
                      "AND (revoked_at IS NOT NULL OR expires_at < :now) AND LEAST(revoked_at, expires_at) < :cut"),
    "known_devices": "SELECT count(*), min(last_seen) FROM known_devices WHERE org_id = :o AND last_seen < :cut",
    "handoff_tokens": ("SELECT count(*), min(expires_at) FROM auth_handoff_tokens WHERE org_id = :o "
                       "AND expires_at < :cut"),
    "proof_results": "SELECT count(*), min(ran_at) FROM proof_checks WHERE org_id = :o AND ran_at < :cut",
    "staff_actions": ("SELECT count(*), min(created_at) FROM admin_actions WHERE target_org_id = :o "
                      "AND created_at < :cut"),
    # rework 1 (Amendment 11, 8) · a day's counts, by the start of that UTC day (a timestamp read as UTC, not the
    # session's zone)
    "judge_payload_counts": ("SELECT count(*), min(CAST(day AS timestamp) AT TIME ZONE 'UTC') FROM judge_payload_daily "
                             "WHERE org_id = :o AND CAST(day AS timestamp) AT TIME ZONE 'UTC' < :cut"),
}
#: The checkpoints outside the workspace's newest kept lineages (newest by the lineage's recompute from genesis, as
#: `usage.purge_proof_checks` ranks them), when the newest lineage began (the moment the others fell out, which the
#: grace runs from), and (rework 2, Amendment 12, 3) the oldest of those checkpoints' `made_at`, whose age is shown.
_CHECKPOINTS_PAST_SQL = text("""
    WITH l AS (SELECT lineage_id, max(genesis_at) AS g, min(made_at) AS began, count(*) AS n
                 FROM chain_checkpoints WHERE org_id = :o GROUP BY lineage_id),
         r AS (SELECT n, began, row_number() OVER (ORDER BY g DESC) AS rank FROM l)
    SELECT coalesce(sum(n) FILTER (WHERE rank > :kept), 0), (SELECT began FROM r WHERE rank = 1),
           min(began) FILTER (WHERE rank > :kept) FROM r
""")


def _deletion_kinds(settings: Settings) -> dict[str, int | None]:
    """Each kind's period in days, in the order the evidence lists them (`checkpoints` has none: kept by lineage)."""
    from . import usage
    kinds = {"login_events": settings.login_events_retention_days,
             "dead_sessions": settings.user_sessions_dead_retention_days,
             "known_devices": settings.known_devices_retention_days,
             "handoff_tokens": settings.handoff_tokens_retention_days,
             "proof_results": usage.PROOF_CHECKS_KEEP_DAYS, "checkpoints": None,
             "staff_actions": settings.admin_actions_retention_days,
             "judge_payload_counts": usage.PROOF_CHECKS_KEEP_DAYS}
    if settings.traffic_tracking_enabled:
        kinds["traffic_events"] = settings.traffic_retention_days
    return kinds


def _traffic_past(db: Session, org_id, days: int, now: datetime) -> tuple[int, datetime | None]:
    """The workspace's rows in traffic partitions past their time: a partition is dropped once its upper bound is at
    or before the cutoff (`usage.maintain_partitions`); here once it is `DELETION_GRACE` older than that."""
    from . import usage
    cutoff_at = datetime.combine(usage.retention_cutoff(days, now), datetime.min.time(), tzinfo=timezone.utc)
    count, oldest = 0, None
    for name in db.execute(usage._LIST_PARTITIONS_SQL).scalars().all():
        bounds = usage.partition_bounds(db, name)
        if bounds is None or bounds[1] > cutoff_at - DELETION_GRACE:
            continue
        # the name is regex-validated by the listing's own SQL, as the purge relies on
        n, first = db.execute(text(f'SELECT count(*), min(created_at) FROM "{name}" WHERE org_id = :o'),
                              {"o": org_id}).one()
        count += int(n)
        if first is not None and (oldest is None or first < oldest):
            oldest = first
    return count, oldest


def check_deletion(db: Session, org_id, settings: Settings, now: datetime) -> Outcome:
    """L62 · check 13 (section 8.2, 2 and Amendment 10, 4 and 5): per kind of row a purge removes, this workspace's
    rows older than their period plus `DELETION_GRACE`. `fail` when any kind holds any, else `pass`. The evidence
    gives each kind's period, the count past its time and the oldest one's age in days, and whether the staff audit
    chain's break holds staff actions past their time (`usage.purge_admin_actions` keeps them while it stands: the
    promise is then unmet, so the check fails on them like any other). Run for every live workspace. No ids."""
    from . import usage
    from .platform_config import get_marker
    now = _second(now)
    kinds = {}
    for kind, days in _deletion_kinds(settings).items():
        if kind == "checkpoints":
            n, began, first = db.execute(_CHECKPOINTS_PAST_SQL, {
                "o": org_id, "kept": usage.PROOF_CHECKPOINT_LINEAGES_KEPT}).one()
            began = checkpoints._aware(began) if began is not None else None
            late = began is not None and now - began > DELETION_GRACE
            # rework 2 (Amendment 12, 3) · the grace runs from the newest lineage's start; the age is the oldest
            # dropped checkpoint's
            past, oldest = (int(n), checkpoints._aware(first)) if late and first is not None else (0, None)
            kinds[kind] = {"period_days": None, "kept_lineages": usage.PROOF_CHECKPOINT_LINEAGES_KEPT,
                           "past_time": past, "oldest_age_days": (now - oldest).days if oldest else None}
            continue
        if kind == "traffic_events":
            past, oldest = _traffic_past(db, org_id, days, now)
        else:
            cut = now - timedelta(days=days) - DELETION_GRACE
            n, oldest = db.execute(text(_DELETION_SQL[kind]), {"o": org_id, "cut": cut, "now": now}).one()
            past = int(n)
        oldest = checkpoints._aware(oldest) if oldest is not None else None
        kinds[kind] = {"period_days": days, "past_time": past,
                       "oldest_age_days": (now - oldest).days if oldest is not None and past else None}
    held = bool(get_marker(db, usage.ADMIN_CHAIN_BREAK_MARKER))
    evidence = {"grace_hours": int(DELETION_GRACE.total_seconds() // 3600), "kinds": kinds,
                "traffic_tracking": bool(settings.traffic_tracking_enabled), "held_by_staff_chain_break": held}
    return Outcome("fail" if any(k["past_time"] for k in kinds.values()) else "pass", evidence)


# ── 6 · retention ─────────────────────────────────────────────────────────────────────────────────────────────────

def _parse(value) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")) if value else None
    except ValueError:
        return None


def check_retention(db: Session, settings: Settings, now: datetime) -> Outcome:
    """Every purge of `usage.run_once` (and traffic partition maintenance when traffic tracking is on) succeeded in
    the last 48 hours, by the step markers `usage._step` writes.

    Rework 1, R4 · a step with no marker yet has not run (`not_run`), which is not stale: the first pass after the
    first deploy runs before `run_once` has written any. The check fails when a recorded step has no success in 48
    hours, and is `not_run` when only unrecorded steps keep it from passing.

    L55 (#671, 2) · only for the first 48 hours of `retention` results: once the oldest recorded `retention` result is
    48 hours old, a step still unrecorded fails (`recorded: false`), so a usage loop that never runs, or never records,
    cannot keep the check grey for good."""
    from . import usage
    now = _second(now)
    first = db.execute(select(func.min(PlatformProofCheck.ran_at))
                       .where(PlatformProofCheck.check_name == "retention")).scalar()
    first = _second(first)
    unrecorded = "fail" if first is not None and now - first >= RETENTION_WINDOW else "not_run"
    names = list(usage.RETENTION_STEPS) + ([usage.TRAFFIC_STEP] if settings.traffic_tracking_enabled else [])
    steps = {}
    for what in names:
        row = db.get(PlatformConfig, usage.STEP_MARKER_PREFIX + usage.step_slug(what))
        value = row.value if row is not None and isinstance(row.value, dict) else {}
        last_ok = _parse(value.get("ok_at"))
        fresh = last_ok is not None and now - last_ok <= RETENTION_WINDOW
        steps[usage.step_slug(what)] = {
            "result": unrecorded if row is None else ("pass" if fresh else "fail"), "recorded": row is not None,
            "last_ok_at": shown_time(last_ok), "last_failed_at": shown_time(_parse(value.get("failed_at"))),
            "last_error": value.get("error"), "within_window": fresh}
    results = {s["result"] for s in steps.values()}
    result = "fail" if "fail" in results else ("not_run" if "not_run" in results else "pass")
    evidence = {"window_hours": int(RETENTION_WINDOW.total_seconds() // 3600), "first_result_at": shown_time(first),
                "steps": steps}
    return Outcome(result, evidence, now - RETENTION_WINDOW, now)


# ── 7 · restore ───────────────────────────────────────────────────────────────────────────────────────────────────

def check_restore(db: Session, settings: Settings, now: datetime) -> Outcome:
    """The drill's marker in `BACKUP_DIR`, the read-only mount both containers have: present, its pass line well
    formed, and no older than `RESTORE_INTERVAL_DAYS` nor more than an hour ahead. `not_configured` without
    `BACKUP_DIR`. L55 (#671, 4) · a line of the right shape holding an impossible date (`2026-02-30...`) is
    `malformed`, a failed check, not a check that did not run."""
    now = _second(now)
    interval = timedelta(days=RESTORE_INTERVAL_DAYS)
    base = {"interval_days": RESTORE_INTERVAL_DAYS}
    if not settings.backup_dir:
        return Outcome("not_configured", base | {"backup_dir": "unset"})
    period = (now - interval, now)
    try:
        lines = (Path(settings.backup_dir) / RESTORE_MARKER).read_text(encoding="utf-8").strip().splitlines()
    except OSError:
        return Outcome("fail", base | {"marker": "missing"}, *period)
    m = _RESTORE_LINE.fullmatch(lines[0].strip()) if lines else None
    at = _parse(m.group(1)) if m else None
    if at is None:
        return Outcome("fail", base | {"marker": "malformed"}, *period)
    age = int((now - at).total_seconds())
    evidence = base | {"marker": "present", "drill_passed_at": shown_time(at), "age_seconds": age, "dump": m.group(2)}
    fresh = -3600 <= age <= interval.total_seconds()
    return Outcome("pass" if fresh else "fail", evidence, *period)


# ── 8 · isolation ─────────────────────────────────────────────────────────────────────────────────────────────────

def check_isolation(db: Session, settings: Settings, now: datetime) -> Outcome:
    """One transaction in its own session, always rolled back. As the login role: per table, one workspace that has
    rows. Then the scope is set to a fresh random workspace and the confined role is taken through the step every
    request takes (`auth._take_app_role`); the role must be the configured one, row-level security active on each
    table, and neither any row nor the found workspace's rows readable. Nothing is written and no grant or policy
    is touched. A table with no rows anywhere is `untested`; without ledger rows the probe has not run."""
    from . import auth
    from .db import SessionLocal
    role = settings.db_app_role
    tables: dict[str, str] = {}
    own = SessionLocal()
    try:
        found = {t: own.execute(text(f'SELECT org_id FROM "{t}" WHERE org_id IS NOT NULL LIMIT 1')).scalar()
                 for t in ISOLATION_TABLES}
        own.execute(text("SELECT set_config('app.current_org', :o, true)"), {"o": str(uuid.uuid4())})
        auth._take_app_role(own)
        confined = bool(role) and own.execute(text("SELECT current_user")).scalar() == role
        for t in ISOLATION_TABLES:
            if found[t] is None:
                tables[t] = "untested"
                continue
            active = own.execute(text("SELECT row_security_active(CAST(:t AS regclass))"), {"t": t}).scalar()
            seen = (own.execute(text(f'SELECT 1 FROM "{t}" LIMIT 1')).first() is not None
                    or own.execute(text(f'SELECT 1 FROM "{t}" WHERE org_id = :o LIMIT 1'),
                                   {"o": found[t]}).first() is not None)
            tables[t] = "rls_off" if not active else ("leak" if seen else "clean")
    finally:
        own.rollback()
        own.close()
    tested = [t for t, v in tables.items() if v != "untested"]
    evidence = {"role_confined": confined, "tables": tables, "tested": len(tested),
                "untested": len(tables) - len(tested)}
    if not confined or any(v in ("leak", "rls_off") for v in tables.values()):
        return Outcome("fail", evidence)
    if tables["audit_logs"] == "untested":
        return Outcome("not_run", evidence)
    return Outcome("pass", evidence)


# ── 15 · site_security ────────────────────────────────────────────────────────────────────────────────────────────

#: L62 · a certificate with fewer days left than this fails the check (Let's Encrypt renews at 30).
SITE_CERT_MIN_DAYS = 14
SITE_TIMEOUT_SECONDS = 10
#: HSTS must ask for at least a year.
HSTS_MIN_MAX_AGE = 31536000
#: The rules each page is held to, named in the evidence when one misses (never a header's value).
SITE_RULES = ("hsts", "content_security_policy", "nosniff", "frame_protection", "referrer_policy")
_MAX_AGE = re.compile(r"max-age\s*=\s*\"?(\d+)", re.I)
#: L63 rework 2 · a CSP source that lets any site of a kind frame the page: `*`, a host with `*`, a bare scheme.
_OPEN_SOURCE = re.compile(r"\*|^[a-z][a-z0-9+.-]*:$", re.I)


def _fetch(url: str, timeout: float) -> tuple[int, list[tuple[str, str]], str]:
    """One HTTPS GET of `url`: the certificate verified (the default context, with the host name), no redirect
    followed (`http.client` follows none), no cookie and no credential. Returns the status, the headers and the
    certificate's `notAfter`. Tests replace this seam; one integration test drives it against a local TLS server."""
    parts = urlsplit(url)
    conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=timeout,
                                       context=ssl.create_default_context())
    try:
        conn.request("GET", parts.path or "/", headers={"User-Agent": "foxy-site-check", "Accept": "text/html"})
        # Read before the response: `getresponse` drops the socket when the server closes the connection.
        cert = conn.sock.getpeercert() if conn.sock is not None else {}
        resp = conn.getresponse()
        headers = resp.getheaders()
        resp.read()
        return resp.status, headers, (cert or {}).get("notAfter", "")
    finally:
        conn.close()


def _closed_frame_ancestors(csp: str) -> bool:
    """L63 rework 2 (Amendment 16, 2): whether a policy of `csp` has a `frame-ancestors` naming no wildcard source
    (no `*`, no host with `*`, no bare scheme such as `https:`). A header's policies are comma-separated and each is
    enforced, so one closed directive is enough; within a policy a browser reads the first `frame-ancestors`."""
    for policy in csp.split(","):
        for directive in policy.split(";"):
            name, *sources = directive.split() or [""]
            if name.lower() == "frame-ancestors":
                if not any(_OPEN_SOURCE.search(s) for s in sources):
                    return True
                break
    return False


def missing_site_rules(headers: list[tuple[str, str]]) -> list[str]:
    """The names of `SITE_RULES` these served headers miss: HSTS with `max-age` of at least a year, a
    Content-Security-Policy, `nosniff`, frame protection (`X-Frame-Options` DENY or SAMEORIGIN, or a CSP
    `frame-ancestors` naming no wildcard source), and a Referrer-Policy. Header names are matched without case."""
    h: dict[str, str] = {}
    for name, value in headers:
        key = name.lower()
        h[key] = f"{h[key]}, {value}" if key in h else value
    hsts = _MAX_AGE.search(h.get("strict-transport-security", ""))
    csp = h.get("content-security-policy", "")
    rules = {
        "hsts": bool(hsts and int(hsts.group(1)) >= HSTS_MIN_MAX_AGE),
        "content_security_policy": bool(csp.strip()),
        "nosniff": h.get("x-content-type-options", "").strip().lower() == "nosniff",
        "frame_protection": (h.get("x-frame-options", "").strip().upper() in ("DENY", "SAMEORIGIN")
                             or _closed_frame_ancestors(csp)),
        "referrer_policy": bool(h.get("referrer-policy", "").strip()),
    }
    return [name for name in SITE_RULES if not rules[name]]


def check_site_security(db: Session, settings: Settings, now: datetime) -> Outcome:
    """L62 · check 15 (section 8.2, 5 and Amendment 10, 7; the owner's D10.1): each URL of `SITE_CHECK_URLS` fetched
    once (`_fetch`). A URL fails when its certificate does not verify, has fewer than `SITE_CERT_MIN_DAYS` days left,
    or a rule of `SITE_RULES` misses; it is `not_run` when it cannot be reached (the error's type only) or answers
    anything but 2xx (rework 1, Amendment 11, 6: nginx's `always` headers ride on a 404 or a 5xx too, so such an
    answer says nothing of the page; `error: "status"` and the status). The check
    fails if any URL fails, else is `not_run` if any was not reached, else passes; `not_configured` with no URL. The
    evidence names each URL's host and path (both public, Foxy's own), its days left and its missing rules, never a
    header's value. It reads no database, so no transaction is open across the requests."""
    now = _second(now)
    urls = [u.strip() for u in (settings.site_check_urls or "").split(",") if u.strip()]
    if not urls:
        return Outcome("not_configured", {"urls": [], "setting": "SITE_CHECK_URLS"})
    entries = []
    for url in urls:
        parts = urlsplit(url)
        entry = {"host": parts.hostname, "path": parts.path or "/"}
        if parts.scheme != "https" or not parts.hostname:
            entries.append(entry | {"result": "fail", "error": "not_https"})
            continue
        try:
            status, headers, not_after = _fetch(url, SITE_TIMEOUT_SECONDS)
        except ssl.SSLCertVerificationError as exc:
            entries.append(entry | {"result": "fail", "error": type(exc).__name__})
            continue
        except (OSError, http.client.HTTPException) as exc:
            entries.append(entry | {"result": "not_run", "error": type(exc).__name__})
            continue
        if not 200 <= int(status) < 300:
            entries.append(entry | {"result": "not_run", "error": "status", "status": int(status)})
            continue
        try:
            days_left = int((ssl.cert_time_to_seconds(not_after) - now.timestamp()) // 86400)
        except (TypeError, ValueError):
            days_left = None
        missing = missing_site_rules(headers)
        bad = bool(missing) or days_left is None or days_left < SITE_CERT_MIN_DAYS
        entries.append(entry | {"result": "fail" if bad else "pass", "status": int(status), "days_left": days_left,
                                "missing": missing})
    results = {e["result"] for e in entries}
    result = "fail" if "fail" in results else ("not_run" if "not_run" in results else "pass")
    return Outcome(result, {"urls": entries, "min_days_left": SITE_CERT_MIN_DAYS, "rules": list(SITE_RULES)})


# ── 16 · evidence_pack ────────────────────────────────────────────────────────────────────────────────────────────

def check_evidence_pack(db: Session, org_id, settings: Settings, now: datetime) -> Outcome | None:
    """L63 · check 16 (section 10.4, 5 and Amendment 13, 3): Foxy's public verifier checks the workspace's evidence
    pack every night. None (nothing recorded) before `EVIDENCE_PACK_HOUR` UTC and once today's result is recorded, so
    it runs on the first pass after 02:00 only. `not_run` before the workspace's first digest. Otherwise the pack of the
    days kept (up to 400 sealed days, without record speed, which is not sealed) goes to a temp file, deleted after,
    and the bundled verifier runs on it in a subprocess (`sys.executable`, `--json`, `EVIDENCE_PACK_TIMEOUT_SECONDS`)
    with no transaction open meanwhile. Exit 0 is `pass`; exit 1 is `fail` with the first day that does not verify,
    never a value; a timeout, a crash or any other exit is `not_run` with the error's type or the exit code only."""
    from . import evidence_pack
    now = _second(now)
    today = now.astimezone(timezone.utc).date()
    due = datetime(today.year, today.month, today.day, EVIDENCE_PACK_HOUR, tzinfo=timezone.utc)
    if now < due:
        return None
    done = db.execute(select(ProofCheck.ran_at).where(ProofCheck.org_id == org_id,
                                                      ProofCheck.check_name == "evidence_pack",
                                                      ProofCheck.ran_at >= due).limit(1)).first()
    if done is not None:
        return None
    sealed = evidence_pack.sealed_range(db, org_id)
    if sealed is None:
        return Outcome("not_run", {"digests": 0})
    first = max(sealed[0], sealed[1] - timedelta(days=evidence_pack.DAYS_MAX - 1))
    last = sealed[1]
    data = evidence_pack.build(db, org_id, name=None, first=first, last=last, now=now)
    db.rollback()
    fd, path = tempfile.mkstemp(prefix="foxy-evidence-pack-", suffix=".zip")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        try:
            run = subprocess.run([sys.executable, "-I", str(evidence_pack.VERIFIER_PATH), path, "--json"],
                                 capture_output=True, text=True, timeout=EVIDENCE_PACK_TIMEOUT_SECONDS)
        except (subprocess.TimeoutExpired, OSError) as exc:
            return Outcome("not_run", {"error": type(exc).__name__})
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass
    if run.returncode not in (0, 1):
        return Outcome("not_run", {"error": "exit_code", "exit_code": int(run.returncode)})
    try:
        pack = json.loads(run.stdout)["pack"]
        evidence = {"days_checked": int(pack["days"]), "first_day": pack["first_day"], "last_day": pack["last_day"],
                    "newest_published_day": pack["newest_published_day"], "lists_by_root": int(pack["lists_by_root"]),
                    "verifier": "bundled foxy_verify.py --json"}
    except (ValueError, KeyError, TypeError) as exc:
        return Outcome("not_run", {"error": type(exc).__name__})
    start = datetime(first.year, first.month, first.day, tzinfo=timezone.utc)
    end = datetime(last.year, last.month, last.day, tzinfo=timezone.utc) + timedelta(days=1)
    if run.returncode == 0:
        return Outcome("pass", evidence, start, end)
    return Outcome("fail", evidence | {"first_failed_day": pack.get("first_failed_day")}, start, end)


# ── the pass ──────────────────────────────────────────────────────────────────────────────────────────────────────

def record(db: Session, check: str, org_id, outcome: Outcome, ran_at: datetime) -> None:
    """Stage one result with its hash. No commit."""
    ran_at, start, end = _second(ran_at), _second(outcome.period_start), _second(outcome.period_end)
    h = evidence_hash(check=check, org_id=org_id, result=outcome.result, ran_at=ran_at, period_start=start,
                      period_end=end, evidence=outcome.evidence)
    fields = dict(check_name=check, result=outcome.result, ran_at=ran_at, period_start=start, period_end=end,
                  evidence=outcome.evidence, evidence_hash=h)
    db.add(PlatformProofCheck(**fields) if org_id is None else ProofCheck(org_id=org_id, **fields))


def _turn(db: Session, check: str, org_id, result: str) -> str | None:
    """L55 · the customer alert's turn for this result (Amendment 3, 7): `red` for a `fail` after a `pass` or after no
    decisive result, `green` for a `pass` after a `fail`, else None. Against the newest earlier decisive result of the
    same check, read before this one is recorded: `not_run` and `not_configured` never move it."""
    if result not in ("pass", "fail"):
        return None
    prev = db.execute(select(ProofCheck.result).where(ProofCheck.org_id == org_id, ProofCheck.check_name == check,
                                                      ProofCheck.result.in_(("pass", "fail")))
                      .order_by(ProofCheck.ran_at.desc()).limit(1)).scalar()
    if result == "fail" and prev != "fail":
        return "red"
    if result == "pass" and prev == "fail":
        return "green"
    return None


def _run_one(db: Session, check: str, org_id, settings: Settings, now: datetime) -> Outcome | None:
    fn = globals()[f"check_{check}"]
    try:
        out = fn(db, settings, now) if org_id is None else fn(db, org_id, settings, now)
    except Exception as exc:                   # noqa: BLE001 (one check must not stop the pass)
        db.rollback()
        log.warning("proof check %s did not run for %s (%s)", check, org_id or "the platform", type(exc).__name__)
        out = Outcome("not_run", {"error": type(exc).__name__})
    if out is None:
        db.rollback()
        return None
    try:
        if org_id is not None and check in WORKSPACE_CHECKS:
            turn = _turn(db, check, org_id, out.result)
            if turn is not None:
                from . import user_notifications
                user_notifications.stage_live_proof_alerts(db, org_id=org_id, check=check, turn=turn, now=now)
        record(db, check, org_id, out, now)
        db.commit()
    except Exception as exc:                   # noqa: BLE001
        db.rollback()
        log.warning("proof check %s for %s was not recorded (%s)", check, org_id or "the platform",
                    type(exc).__name__)
        return None
    return out


def run_pass(settings: Settings | None = None, now: datetime | None = None) -> None:
    """One pass: the day digests of every closed day a live workspace lacks (L63, first: Amendment 13, 5), the platform
    checks, then each live workspace's checks (the record checks only where it holds records), then the staff alert.
    As the login role, which row-level security does not narrow."""
    from .db import SessionLocal
    settings = settings or get_settings()
    now = _second(now or datetime.now(timezone.utc))
    db = SessionLocal()
    try:
        try:
            from . import proof_digest
            proof_digest.make_digests(db, now)
        except Exception as exc:               # noqa: BLE001 (the checks run even when no digest could be made)
            db.rollback()
            log.warning("day digests were not made (%s)", type(exc).__name__)
        for check in PLATFORM_CHECKS:
            _run_one(db, check, None, settings, now)
        org_ids = db.execute(select(Organization.id).where(Organization.deleted_at.is_(None))
                             .order_by(Organization.id)).scalars().all()
        db.rollback()
        for oid in org_ids:
            has_records = db.execute(select(AuditLog.seq).where(AuditLog.org_id == oid).limit(1)).first() is not None
            for check in WORKSPACE_CHECKS:
                if check in RECORD_CHECKS and not has_records:
                    continue
                _run_one(db, check, oid, settings, now)
        try:
            alert_failures(db, settings, now)
        except Exception as exc:               # noqa: BLE001
            db.rollback()
            log.warning("proof alert failed (%s)", type(exc).__name__)
    finally:
        db.close()


# ── the staff alert ───────────────────────────────────────────────────────────────────────────────────────────────

def alert_failures(db: Session, settings: Settings, now: datetime) -> None:
    """Per check, the workspaces whose latest result (in the last two days) is `fail`, or `platform`. A failing set
    alerts staff once (`notify.alert_operators_once`, marker `ops.proof_fail.<check>`, keyed on the count and a hash
    of the sorted workspace ids); a check with no failure clears its marker, so the next failure alerts again. The
    words name the check and the count, never a workspace or anything a record holds."""
    from .notify import alert_operators_once
    from .platform_config import get_marker, set_marker
    since = now - timedelta(days=2)
    failing: dict[str, list[str]] = {c: [] for c in CHECKS}
    for oid, check, result in db.execute(text("""
            SELECT DISTINCT ON (p.org_id, p.check_name) p.org_id, p.check_name, p.result
              FROM proof_checks p JOIN organizations o ON o.id = p.org_id AND o.deleted_at IS NULL
             WHERE p.ran_at > :since ORDER BY p.org_id, p.check_name, p.ran_at DESC"""), {"since": since}):
        if result == "fail" and check in failing:
            failing[check].append(str(oid))
    for check, result in db.execute(text("""
            SELECT DISTINCT ON (check_name) check_name, result FROM platform_proof_checks
             WHERE ran_at > :since ORDER BY check_name, ran_at DESC"""), {"since": since}):
        if result == "fail" and check in failing:
            failing[check] = ["platform"]
    db.rollback()
    when = canonical_time(_second(now))
    for check in CHECKS:
        marker = FAIL_MARKER_PREFIX + check
        ids = sorted(failing[check])
        if not ids:
            if get_marker(db, marker):
                set_marker(db, marker, "")
                db.commit()
            continue
        if ids == ["platform"]:
            key, where = "1:platform", "the platform"
        else:
            key = f"{len(ids)}:{hashlib.sha256(','.join(ids).encode()).hexdigest()[:16]}"
            where = f"{len(ids)} workspace(s)"
        body = (f"The {check} check failed for {where} in the Live proof pass at {when}. Each result and its "
                f"evidence are in proof_checks and platform_proof_checks, and each workspace sees its own at "
                f"GET /v1/proof. This is sent once for this set of failures, and again if the set changes or the "
                f"check fails again after passing.")
        alert_operators_once(
            db, settings.alert_email, marker=marker, key=key, title=f"Live proof: the {check} check failed",
            body=body, preheader=f"The {check} check failed for {where}.",
            subject=f"[Foxy Audit] Live proof: {check} failed", target_type=f"proof.{check}",
            announce=lambda c=check, w=where: log.warning("live proof: %s failed for %s", c, w))


# ── the worker's thread ───────────────────────────────────────────────────────────────────────────────────────────

def _wait(stopping: dict, seconds: float) -> None:
    waited = 0.0
    while waited < seconds and not stopping["flag"]:
        time.sleep(1.0)
        waited += 1.0


def proof_loop(stopping: dict, s: Settings) -> None:
    """Every `PASS_EVERY_SECONDS`, in its own thread and sessions, so the weekly recompute of a large chain never
    holds up the purges (`usage_loop`) or grading.

    L55 (Amendment 3, D10) · the first pass waits one usage interval (`usage_rollup_interval`): `usage_loop` starts
    with this thread and its `run_once` records the purge steps, so a deploy that adds a step does not have
    `retention` read it unrecorded first."""
    log.info("Live proof ON (a pass every %ss, the first after %ss)", PASS_EVERY_SECONDS, s.usage_rollup_interval)
    _wait(stopping, s.usage_rollup_interval)
    while not stopping["flag"]:
        try:
            run_pass(s)
        except Exception as exc:               # noqa: BLE001 (a bad pass must not kill the thread)
            log.warning("proof pass error (%s)", type(exc).__name__)
        _wait(stopping, PASS_EVERY_SECONDS)


__all__ = ["check_egress", "check_judge_payload", "check_deletion", "check_site_security", "check_evidence_pack",
           "DAILY_CHECKS", "EVIDENCE_PACK_HOUR", "EVIDENCE_PACK_TIMEOUT_SECONDS", "CHECKS", "WORKSPACE_CHECKS", "PLATFORM_CHECKS", "RECORD_CHECKS", "RESULTS", "ISOLATION_TABLES",
           "Outcome", "canonical_time", "canonical_json", "evidence_hash", "record", "run_pass", "alert_failures",
           "proof_loop", "check_chain", "check_anchor", "check_local_checks", "check_grading", "check_capture",
           "check_keys", "check_retention", "check_restore", "check_isolation"]
