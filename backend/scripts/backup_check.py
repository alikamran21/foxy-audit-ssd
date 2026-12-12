#!/usr/bin/env python3
"""Backup-missed check for the host (#309). Stdlib only; runs outside the
containers, from cron, under the VM's own identity.

What it does, in order:

  1. finds the newest dump under ``--backup-dir`` (deploy/backups by default),
     ``foxy_*.sql.gz.gpg`` since #557 (a plain ``foxy_*.sql.gz`` is still found,
     and is a problem), and its age;
  2. unless ``--no-gcloud``, runs a READ-ONLY ``gcloud compute snapshots list``
     for the newest snapshot of ``--disk`` and writes its ``creationTimestamp``
     as one line to ``<backup-dir>/snapshot-latest.txt``, the marker the
     containers read (app/backup_check.py) so /admin/v1/health can report the
     snapshot side too, with no GCP right inside any container;
  3. prints one line per artefact and exits 1 if either is older than
     ``--max-age-hours`` (36), so a cron line that mails on non-zero exit, or
     just ``>> deploy/backups/backup.log``, records the gap.

Install (VM), after the 03:15 UTC backup and before the 07:xx PKT morning:

    45 3 * * *  cd /home/<user>/foxy-audit && python3 backend/scripts/backup_check.py >> deploy/backups/backup.log 2>&1

No admin right is needed: ``snapshots list`` is a read, and the marker is a
plain file in a directory the cron user already writes dumps into. Nothing
here creates, deletes or modifies anything in GCP.
"""
from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

# Kept equal to backend/app/backup_check.DUMP_GLOBS and SKESK_TAGS (#557).
DUMP_GLOBS = ("foxy_*.sql.gz.gpg", "foxy_*.sql.gz")
SKESK_TAGS = (0x8C, 0x8D, 0x8E, 0xC3)
SNAPSHOT_MARKER = "snapshot-latest.txt"
# Kept equal to backend/app/backup_check.MIN_DUMP_BYTES: a 20-byte gzip of a
# failed pg_dump is not a backup, whatever its mtime says.
MIN_DUMP_BYTES = 4096
# Kept equal to backend/app/backup_check.MAX_OPENPGP_HEADERS and DAMAGED (#557 rework): the packet walk's bound,
# and what a sealed dump that does not walk to its last byte reads as.
MAX_OPENPGP_HEADERS = 4_000_000
DAMAGED = "cut off or damaged (the OpenPGP packets do not end at the end of the file)"
# Kept equal to backend/app/backup_check's (#557 rework 2): sealed means an encrypted-data packet after the session
# key; a literal-data or compressed packet at the top level is plain data.
ENCRYPTED_TAGS = (9, 18, 20)
PLAIN_TAGS = (8, 11)
NOT_SEALED = "not encrypted (#557): no encrypted-data packet (tag 9, 18 or 20) after the session key"


def newest_dump(backup_dir: Path):
    best = None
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


def openpgp_problem(fh, size: int):
    """Why the open file is not one whole OpenPGP stream of `size` bytes, or None
    (the app's twin): the packet lengths walked from the first byte, the bodies
    seeked over, never decrypted, landing exactly on the end of the file. Old and
    new formats, partial body lengths. DAMAGED is decided first: only a walk that
    lands is judged by its top-level tags. Then sealed means an encrypted-data
    packet (ENCRYPTED_TAGS); a top-level literal-data or compressed one (PLAIN_TAGS)
    is not encrypted; other tags are walked over."""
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


def dump_problem(path: Path, size: int):
    """Why the file is not a usable dump, or None: the size floor, then the format
    (#557: a sealed dump opens with an OpenPGP symmetric-key packet and its packet
    lengths walk to the last byte; a plain gzip dump is not encrypted). backup.sh
    checks the sealed stream decrypts to a whole gzip before it renames it into
    place, since no check here holds the key; the walk finds one cut off or grown
    after that."""
    if size < MIN_DUMP_BYTES:
        return f"{size} bytes, under the {MIN_DUMP_BYTES}-byte floor"
    try:
        # Unbuffered, as the app's twin (rework 2): through a buffer each seek past it refilled 8 KiB and a walk read
        # most of the dump; raw, it reads a few bytes a chunk.
        with path.open("rb", buffering=0) as fh:
            head = fh.read(1)
            if not path.name.endswith(".gpg"):
                return "not encrypted (#557): a plain dump; backup.sh writes foxy_<stamp>.sql.gz.gpg"
            if not head or head[0] not in SKESK_TAGS:
                return "not an OpenPGP encrypted file"
            return openpgp_problem(fh, size)
    except OSError as exc:
        return f"unreadable ({type(exc).__name__})"


def newest_snapshot(disk: str, gcloud: str) -> datetime | None:
    """The newest snapshot's creationTimestamp for the disk, read-only, or None
    when gcloud is absent, fails, or lists nothing. Prints why on stderr."""
    if not gcloud:
        print("snapshot: gcloud not on PATH, snapshot side not measured", file=sys.stderr)
        return None
    cmd = [gcloud, "compute", "snapshots", "list",
           f"--filter=sourceDisk~{disk}", "--sort-by=~creationTimestamp", "--limit=1",
           "--format=value(creationTimestamp)"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"snapshot: gcloud failed ({type(exc).__name__}), not measured", file=sys.stderr)
        return None
    if out.returncode != 0:
        print(f"snapshot: gcloud exit {out.returncode}: {out.stderr.strip()[:200]}", file=sys.stderr)
        return None
    line = out.stdout.strip().splitlines()[0].strip() if out.stdout.strip() else ""
    if not line:
        print(f"snapshot: no snapshot lists for sourceDisk~{disk}", file=sys.stderr)
        return None
    try:
        when = datetime.fromisoformat(line.replace("Z", "+00:00"))
    except ValueError:
        print(f"snapshot: unparseable creationTimestamp {line!r}", file=sys.stderr)
        return None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n", 1)[0])
    ap.add_argument("--backup-dir", default=str(Path(__file__).resolve().parents[2] / "deploy" / "backups"))
    ap.add_argument("--disk", default="devops", help="sourceDisk filter for the snapshot list")
    ap.add_argument("--max-age-hours", type=float, default=36.0)
    ap.add_argument("--no-gcloud", action="store_true", help="dump side only; do not touch the marker")
    ap.add_argument("--now", default=None, help=argparse.SUPPRESS)   # tests: an ISO instant
    args = ap.parse_args(argv)

    now = (datetime.fromisoformat(args.now).astimezone(timezone.utc) if args.now
           else datetime.now(timezone.utc))
    limit = args.max_age_hours * 3600
    backup_dir = Path(args.backup_dir)
    stale = False

    found = newest_dump(backup_dir) if backup_dir.is_dir() else None
    if found is None:
        print(f"dump: NONE under {backup_dir}: STALE")
        stale = True
    else:
        name, when, size = found
        age = (now - when).total_seconds()
        problem = dump_problem(backup_dir / name, size)
        flag = "STALE" if (age > limit or problem) else "ok"
        print(f"dump: {name} {when.isoformat()} age={age / 3600:.1f}h size={size} {flag}"
              + (f": {problem}" if problem else ""))
        stale = stale or age > limit or problem is not None

    if not args.no_gcloud:
        snap = newest_snapshot(args.disk, shutil.which("gcloud"))
        if snap is not None:
            age = (now - snap).total_seconds()
            flag = "STALE" if age > limit else "ok"
            print(f"snapshot: {snap.isoformat()} age={age / 3600:.1f}h {flag}")
            stale = stale or age > limit
            try:
                (backup_dir / SNAPSHOT_MARKER).write_text(snap.isoformat() + "\n", encoding="utf-8")
            except OSError as exc:
                print(f"snapshot: could not write {SNAPSHOT_MARKER}: {exc}", file=sys.stderr)
    return 1 if stale else 0


if __name__ == "__main__":
    sys.exit(main())
