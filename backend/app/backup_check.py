"""Backup-missed detection (#309).

Two copies of production state exist and nothing watched either: the nightly
`deploy/backup.sh` dump on the VM and GCP's daily disk snapshot in `eu`
(deploy/BACKUP_RUNBOOK.md). A day the cron skipped, or a schedule that stopped,
was invisible unless someone listed the artefacts inside the retention window.

This module reads what the box can see WITHOUT any GCP right:

  * the newest dump under `BACKUP_DIR` (`foxy_*.sql.gz.gpg`, sealed since #557;
    a plain `foxy_*.sql.gz` is still found, and is a problem); the dump's own
    mtime is the signal, through a read-only bind mount of `deploy/backups/`;
  * `<BACKUP_DIR>/snapshot-latest.txt`, when it exists: one line, the newest
    snapshot's `creationTimestamp`, written on the host by
    `backend/scripts/backup_check.py` from a read-only `gcloud compute snapshots
    list` under the VM's own identity. Absent = not measured, and it is
    reported as exactly that, never as fresh.

Either artefact older than `BACKUP_STALE_AFTER_SECONDS` (36 h by default: one
missed night plus the slack of a slow one) is `backup: stale` on
/admin/v1/health, Overall degraded, and a staff notification once per gap. The
same function serves the API's page and the worker's pager, from the same
files, so the two cannot disagree.
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy.orm import Session

from .config import Settings

log = logging.getLogger("foxy.backup")

#: What backup.sh names its dumps. The avatar tar shares the stamp; the dump is
#: the one that is always written, so it is the one that is watched. #557 · sealed
#: with gpg since 2026-10-17 (`.sql.gz.gpg`). The plain ones written before are
#: still found, so the newest file is judged by what it is: a plain one is a problem.
DUMP_GLOBS = ("foxy_*.sql.gz.gpg", "foxy_*.sql.gz")
#: The first byte of an OpenPGP symmetric-key session packet (tag 3), the packet
#: `gpg --symmetric` writes first: old format 0x8C-0x8E, new format 0xC3.
SKESK_TAGS = (0x8C, 0x8D, 0x8E, 0xC3)
#: Written by backend/scripts/backup_check.py on the host, never by a container.
SNAPSHOT_MARKER = "snapshot-latest.txt"
#: deploy-b3 review · mtime alone is not a backup. `pg_dump | gzip > $OUT` with a
#: failed pg_dump leaves a fresh, valid, 20-byte gzip of nothing (backup.sh now
#: writes to .part and renames, but the check must not trust that either). A real
#: dump of this schema — 78 migrations of DDL before any row — gzips to well
#: over this; anything under it is not a database.
MIN_DUMP_BYTES = 4096
#: #557 rework · the most OpenPGP length headers the whole-file walk reads (each partial-body chunk is one). gpg 2.4
#: seals a stream in partial chunks of 1 to 16 KiB, so this walks a dump of 4 GB or more; a file of tiny packets
#: costs at most this many small reads, and one past it is a problem, never `ok`.
MAX_OPENPGP_HEADERS = 4_000_000
#: What a sealed dump whose packet walk does not land on its last byte reads as.
DAMAGED = "cut off or damaged (the OpenPGP packets do not end at the end of the file)"
#: #557 rework 2 · sealed means an encrypted-data packet after the session key (tag 9 SED, 18 SEIPD, 20 AEAD). A
#: literal-data (11) or compressed (8) packet at the top level is plain data in an OpenPGP frame.
ENCRYPTED_TAGS = (9, 18, 20)
PLAIN_TAGS = (8, 11)
NOT_SEALED = "not encrypted (#557): no encrypted-data packet (tag 9, 18 or 20) after the session key"
#: platform_config keys holding the incident last paged, one per side (#309).
DUMP_GAP_MARKER = "ops.backup_dump_gap"
SNAPSHOT_GAP_MARKER = "ops.backup_snapshot_gap"


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _age(value: datetime | None, now: datetime) -> float | None:
    return round(max(0.0, (now - value).total_seconds()), 3) if value else None


def newest_dump(backup_dir: Path) -> tuple[str, datetime, int] | None:
    """(name, mtime as UTC, size) of the newest dump by mtime, or None when there is none."""
    best: tuple[float, str, int] | None = None
    for p in (q for pattern in DUMP_GLOBS for q in backup_dir.glob(pattern)):
        try:
            st = p.stat()
        except OSError:
            continue
        if best is None or st.st_mtime > best[0]:
            best = (st.st_mtime, p.name, st.st_size)
    if best is None:
        return None
    return best[1], datetime.fromtimestamp(best[0], tz=timezone.utc), best[2]


def openpgp_problem(fh, size: int) -> str | None:
    """Why the open file is not one whole OpenPGP stream of `size` bytes, or None.
    Lengths only, never the key: from the first byte it reads each packet's length
    header and seeks over the body (old and new formats; one-, two-, four- and
    five-octet lengths; new-format partial body lengths, which gpg writes to a
    pipe), and the walk must land exactly on the end of the file. DAMAGED is
    decided first (rework 3): only a walk that lands is judged by its top-level
    tags, so bytes appended to a whole sealed stream, or a flipped bit that sends
    the walk into ciphertext, read as damage. Then sealed means at least one
    encrypted-data packet (ENCRYPTED_TAGS: an AEAD packet, tag 20, counts as SEIPD,
    tag 18, does), and a literal-data or compressed packet at the top level
    (PLAIN_TAGS) is not encrypted. Other tags (a marker, a second session key) are
    walked over."""
    pos = headers = 0
    sealed = False
    plain = None

    def at(n: int) -> bytes:
        """Exactly n bytes from pos, fewer only at the end of the file: an unbuffered read may return less."""
        fh.seek(pos)
        out = b""
        while len(out) < n:
            more = fh.read(n - len(out))
            if not more:
                break
            out += more
        return out

    while pos < size:
        head = at(1)
        if not head or not head[0] & 0x80:
            return DAMAGED
        tag = head[0] & 0x3F if head[0] & 0x40 else (head[0] >> 2) & 0x0F
        if tag in PLAIN_TAGS and plain is None:
            plain = tag
        sealed = sealed or tag in ENCRYPTED_TAGS
        pos += 1
        partial = True
        while partial:
            headers += 1
            if headers > MAX_OPENPGP_HEADERS:
                return f"more than {MAX_OPENPGP_HEADERS} OpenPGP length headers; not walked to the end"
            partial = False
            if not head[0] & 0x40:              # old format: the length's width is in the header byte
                if head[0] & 0x03 == 3:
                    return "an OpenPGP packet of indeterminate length, whose end cannot be checked"
                width = (1, 2, 4)[head[0] & 0x03]
                ln = at(width)
                if len(ln) < width:
                    return DAMAGED
                pos += width + int.from_bytes(ln, "big")
                continue
            ln = at(5)                          # new format
            if not ln:
                return DAMAGED
            if ln[0] < 192:
                pos += 1 + ln[0]
            elif ln[0] < 224:
                if len(ln) < 2:
                    return DAMAGED
                pos += 2 + ((ln[0] - 192) << 8) + ln[1] + 192
            elif ln[0] == 255:
                if len(ln) < 5:
                    return DAMAGED
                pos += 5 + int.from_bytes(ln[1:5], "big")
            else:                               # a partial body: another length header follows the chunk
                pos += 1 + (1 << (ln[0] & 0x1F))
                partial = True
    if pos != size:
        return DAMAGED
    if plain is not None:
        kind = "literal-data" if plain == 11 else "compressed"
        return f"not encrypted (#557): a {kind} packet (tag {plain}) outside any encryption"
    return None if sealed else NOT_SEALED


def dump_problem(path: Path, size: int) -> str | None:
    """Why this file is not a usable dump, or None. A stat, one byte, then a walk of
    the packet lengths (small reads, the bodies seeked over): the size floor, then
    the format. #557 · a sealed dump opens with an OpenPGP symmetric-key packet.
    What is inside cannot be read without the key, which no container holds, so
    backup.sh decrypts each one and checks it is a whole gzip stream before renaming
    it into place; after that, the packet walk is what finds a file cut off or grown
    (as the old ISIZE trailer check did). A plain gzip dump is not encrypted: since
    2026-10-17 that means it was written unsealed (an old script, a `pg_dump` by
    hand)."""
    if size < MIN_DUMP_BYTES:
        return f"{size} bytes, under the {MIN_DUMP_BYTES}-byte floor"
    try:
        # Unbuffered (rework 2): this runs on every admin /health and /alerts request, and through a buffer each seek
        # past it refilled 8 KiB, so a walk over gpg's 1 to 16 KiB chunks read most of the dump. Raw, it reads a few
        # bytes a chunk.
        with path.open("rb", buffering=0) as fh:
            head = fh.read(1)
            if not path.name.endswith(".gpg"):
                return "not encrypted (#557): a plain dump; backup.sh writes foxy_<stamp>.sql.gz.gpg"
            if not head or head[0] not in SKESK_TAGS:
                return "not an OpenPGP encrypted file"
            return openpgp_problem(fh, size)
    except OSError as exc:
        return f"unreadable ({type(exc).__name__})"


def read_snapshot_marker(backup_dir: Path) -> datetime | None:
    """The newest snapshot's creationTimestamp as the host script recorded it,
    or None when the marker is absent or unreadable. A malformed marker is
    logged and treated as absent: an unparseable date must not read as fresh."""
    p = backup_dir / SNAPSHOT_MARKER
    try:
        raw = p.read_text(encoding="utf-8").strip().splitlines()
    except OSError:
        return None
    if not raw:
        return None
    try:
        when = datetime.fromisoformat(raw[0].strip().replace("Z", "+00:00"))
    except ValueError:
        log.warning("backup check: %s holds %r, not an ISO timestamp", p, raw[0][:40])
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def backup_status(settings: Settings, *, now: datetime | None = None) -> dict:
    """The #309 signal, from the filesystem only.

    status: `unconfigured` (BACKUP_DIR unset — nothing is promised, nothing is
    watched, and the page says so), `ok`, or `stale` (no dump at all, a dump
    older than the threshold, or a snapshot marker older than it).
    """
    now = now or datetime.now(timezone.utc)
    threshold = int(settings.backup_stale_after_seconds)
    out = {
        "status": "unconfigured",
        "dir": settings.backup_dir or None,
        "newest_dump": None,
        "newest_dump_at": None,
        "dump_age_seconds": None,
        "snapshot_at": None,
        "snapshot_age_seconds": None,
        "stale_after_seconds": threshold,
        "dump_stale": None,
        "dump_problem": None,
        "snapshot_stale": None,
    }
    if not settings.backup_dir:
        return out
    backup_dir = Path(settings.backup_dir)
    if not backup_dir.is_dir():
        out["status"] = "stale"
        out["dump_stale"] = True
        out["detail"] = f"{backup_dir} is not a directory the process can read"
        return out

    found = newest_dump(backup_dir)
    if found is not None:
        name, when, size = found
        out["newest_dump"], out["newest_dump_at"] = name, _iso(when)
        out["dump_age_seconds"] = _age(when, now)
        out["dump_problem"] = dump_problem(backup_dir / name, size)
        # a fresh file that is not a dump is a missed backup with a timestamp
        out["dump_stale"] = out["dump_age_seconds"] > threshold or out["dump_problem"] is not None
    else:
        out["dump_stale"] = True         # a configured directory with no dump is a missed backup

    snap = read_snapshot_marker(backup_dir)
    if snap is not None:
        out["snapshot_at"] = _iso(snap)
        out["snapshot_age_seconds"] = _age(snap, now)
        out["snapshot_stale"] = out["snapshot_age_seconds"] > threshold

    out["status"] = "stale" if (out["dump_stale"] or out["snapshot_stale"]) else "ok"
    return out


def gap_keys(status: dict) -> dict[str, str | None]:
    """The identity of each side's gap, or None where that side is not stale:
    the newest dump the dump gap was measured against, the newest snapshot the
    snapshot gap was measured against. A new artefact on a side ends that side's
    gap and a later gap has a new key. KEYED SEPARATELY (deploy-b3 review): one
    combined key re-paged a continuing dump gap every day the snapshot marker
    advanced, and the other way round."""
    def _s(v):
        return v[:19] if v else "none"
    return {
        DUMP_GAP_MARKER: f"dump:{_s(status['newest_dump_at'])}" if status["dump_stale"] else None,
        SNAPSHOT_GAP_MARKER: (f"snap:{_s(status['snapshot_at'])}"
                              if status["snapshot_stale"] else None),
    }


def notify_if_backup_stale(db: Session, settings: Settings, *,
                           now: datetime | None = None) -> bool:
    """Once per gap, per side: a staff notification (and the alert e-mail where
    one is configured) the first time a gap is seen. The incident last paged is
    held in a platform_config marker per side, written in the same commit —
    durable across restarts, and independent of whether any staff member wants
    system notifications (with none, `broadcast` writes no row at all, which is
    why the marker is not the notification). Returns True iff anything was staged."""
    status = backup_status(settings, now=now)
    if status["status"] != "stale":
        return False
    hours = status["stale_after_seconds"] // 3600
    from .notify import alert_operators_once
    staged = False
    for marker, key in gap_keys(status).items():
        if key is None:
            continue
        if marker == DUMP_GAP_MARKER:
            if status["newest_dump_at"] is None:
                what = "no nightly dump at all"
            elif status["dump_problem"]:
                what = (f"the newest dump {status['newest_dump']} is not a usable dump "
                        f"({status['dump_problem']})")
            else:
                what = f"no nightly dump newer than {hours} h"
            at = f" at {status['newest_dump_at']}" if status["newest_dump_at"] else ""
            body = (f"Backup missed: {what} (newest dump: {status['newest_dump'] or 'none'}{at}). "
                    f"Check the cron on the VM (deploy/backup.sh, 03:15 UTC) and "
                    f"deploy/backups/backup.log; the runbook is deploy/BACKUP_RUNBOOK.md. "
                    f"This is sent once per gap.")
        else:
            what = f"no disk snapshot newer than {hours} h"
            body = (f"Backup missed: {what} (newest snapshot: {status['snapshot_at']}). Check "
                    f"the resource policy default-schedule-1 in GCP; the runbook is "
                    f"deploy/BACKUP_RUNBOOK.md. This is sent once per gap.")
        # #586 · the notice, the marker and the email are the shared helper's; the words are this check's.
        if alert_operators_once(db, settings.alert_email, marker=marker, key=key, title="Backup missed", body=body,
                                preheader=what, subject="[Foxy Audit] backup missed", target_type="backup",
                                announce=lambda: log.warning("backup missed: %s", what)):
            staged = True
    return staged


def backup_check_loop(stopping: dict, s: Settings) -> None:
    """The worker's check: every `backup_check_interval_seconds`, own session.
    Hourly rather than daily so a gap is seen within the hour it opens, and
    the once-per-gap key makes the extra passes free."""
    import time
    from .db import SessionLocal
    if not s.backup_dir:
        log.warning("Backup check OFF: BACKUP_DIR is unset, so a missed backup.sh night "
                    "or a stopped snapshot schedule will not be reported (#309)")
        return
    log.info("Backup check ON (dir=%s stale_after=%ss every %ss)",
             s.backup_dir, s.backup_stale_after_seconds, s.backup_check_interval_seconds)
    while not stopping["flag"]:
        db = SessionLocal()
        try:
            notify_if_backup_stale(db, s)
        except Exception as exc:            # noqa: BLE001 — a bad pass must not kill the thread
            log.warning("backup check error: %s", exc)
        finally:
            db.close()
        waited = 0.0
        while waited < s.backup_check_interval_seconds and not stopping["flag"]:
            time.sleep(min(1.0, s.backup_check_interval_seconds - waited))
            waited += 1.0


__all__ = ["backup_status", "notify_if_backup_stale", "backup_check_loop", "gap_keys",
           "newest_dump", "dump_problem", "openpgp_problem", "read_snapshot_marker", "DUMP_GLOBS", "SKESK_TAGS",
           "MAX_OPENPGP_HEADERS", "DAMAGED", "ENCRYPTED_TAGS", "PLAIN_TAGS", "NOT_SEALED", "SNAPSHOT_MARKER", "MIN_DUMP_BYTES", "DUMP_GAP_MARKER", "SNAPSHOT_GAP_MARKER"]

