"""#309 · the host-side check, driven as cron would drive it: a subprocess,
stdlib only, `--no-gcloud` so nothing reaches GCP from a test.

The script is the only thing that can see the disk snapshots (gcloud runs on
the VM, not in a container), so its dump-side logic and its exit code are what
a cron line records. The gcloud side is not exercised here — there is no GCP
in a test — and `newest_snapshot` is unit-driven with a fake `gcloud` instead.
"""
from __future__ import annotations

import gzip
import os
import pathlib
import subprocess
import sys
from datetime import datetime, timedelta, timezone

_SCRIPT = pathlib.Path(__file__).resolve().parents[1] / "scripts" / "backup_check.py"
_NOW = datetime(2026, 9, 21, 7, 0, 0, tzinfo=timezone.utc)


def _run(backup_dir, *extra):
    return subprocess.run(
        [sys.executable, str(_SCRIPT), "--backup-dir", str(backup_dir), "--no-gcloud",
         "--now", _NOW.isoformat(), *extra],
        capture_output=True, text=True, timeout=60)


#: #557 · the first two bytes of an OpenPGP symmetric-key session packet as gpg writes it (old format, tag 3,
#: 13-byte body). The checks never decrypt: they read the packet tag, then walk the packet lengths to the end of the
#: file, so a planted dump needs whole packets but no real ciphertext; backup.sh's own tests seal real dumps with gpg
#: (test_backup_script.py).
_SKESK = b"\x8c\x0d"


def _sealed(body: bytes) -> bytes:
    """A whole sealed stream: the session packet, then one encrypted-data packet (new format, tag 18) whose
    five-octet length is stated, so the packet walk ends on the last byte."""
    return _SKESK + os.urandom(13) + b"\xd2\xff" + len(body).to_bytes(4, "big") + body


def _partial_sealed(chunks: int = 24, tag: int = 0xD2, exp: int = 9) -> bytes:
    """The shape gpg writes to a pipe, built by hand: the encrypted-data body (new format, tag 18 unless `tag` says
    otherwise) in partial chunks of 2**exp bytes (512 by default, the least a first chunk may be: 0xE0 | 9), then a
    last chunk with a two-octet length."""
    out = _SKESK + os.urandom(13) + bytes([tag])
    for _ in range(chunks):
        out += bytes([0xE0 | exp]) + os.urandom(1 << exp)
    last = 300                                   # two octets: ((l1 - 192) << 8) + l2 + 192
    return out + bytes([((last - 192) >> 8) + 192, (last - 192) & 0xFF]) + os.urandom(last)


def _plant(backup_dir, hours_old, stamp="20260919T031502Z", payload=None):
    p = backup_dir / f"foxy_{stamp}.sql.gz.gpg"
    p.write_bytes(_sealed(os.urandom(6000)) if payload is None else _SKESK + payload)
    t = (_NOW - timedelta(hours=hours_old)).timestamp()
    os.utime(p, (t, t))
    return p


def test_a_fresh_dump_exits_zero_and_says_ok(tmp_path):
    _plant(tmp_path, 4)
    r = _run(tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "dump: foxy_20260919T031502Z.sql.gz.gpg" in r.stdout and " ok" in r.stdout
    assert "age=4.0h" in r.stdout


def test_a_40h_old_dump_exits_one_and_says_stale(tmp_path):
    _plant(tmp_path, 40)
    r = _run(tmp_path)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "STALE" in r.stdout and "age=40.0h" in r.stdout


def test_no_dump_at_all_is_stale(tmp_path):
    r = _run(tmp_path)
    assert r.returncode == 1
    assert "dump: NONE" in r.stdout


def test_the_threshold_is_a_flag(tmp_path):
    _plant(tmp_path, 40)
    assert _run(tmp_path, "--max-age-hours", "48").returncode == 0


def test_the_newest_by_mtime_wins_over_the_name(tmp_path):
    """Stamps sort one way, mtimes another: the check reads the clock, not the
    filename, because a restored old dump copied in today is today's file."""
    _plant(tmp_path, 40, stamp="20260921T031502Z")
    _plant(tmp_path, 2, stamp="20260919T031502Z")
    r = _run(tmp_path)
    assert r.returncode == 0
    assert "dump: foxy_20260919T031502Z.sql.gz.gpg" in r.stdout


def test_no_gcloud_writes_no_marker(tmp_path):
    _plant(tmp_path, 2)
    _run(tmp_path)
    assert not (tmp_path / "snapshot-latest.txt").exists()


def test_the_snapshot_side_writes_the_marker_from_a_read_only_listing(tmp_path, monkeypatch):
    """`newest_snapshot` is driven with a fake gcloud on PATH that records the
    argv it was given — proving the command is a LIST with a read-only format,
    never a create/delete — and answers a creationTimestamp."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("bc", _SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    fake = tmp_path / ("gcloud.bat" if os.name == "nt" else "gcloud")
    log = tmp_path / "argv.txt"
    if os.name == "nt":
        fake.write_text(f'@echo %* > "{log}"\r\n@echo 2026-09-20T21:38:54.123-07:00\r\n',
                        encoding="utf-8")
    else:
        fake.write_text(f'#!/bin/sh\necho "$@" > "{log}"\necho 2026-09-20T21:38:54.123-07:00\n',
                        encoding="utf-8")
        fake.chmod(0o755)
    when = mod.newest_snapshot("devops", str(fake))
    assert when == datetime(2026, 9, 21, 4, 38, 54, 123000, tzinfo=timezone.utc)
    argv = log.read_text(encoding="utf-8")
    assert "compute snapshots list" in argv
    assert "sourceDisk~devops" in argv and "--limit=1" in argv
    for verb in ("create", "delete", "update", "add", "remove"):
        assert verb not in argv, f"the check must be read-only; argv carries {verb!r}"


def test_a_fresh_near_empty_file_is_stale_with_the_reason(tmp_path):
    """What a failed dump would leave behind: this minute's mtime, nothing inside.
    The host check must not call it a backup."""
    _plant(tmp_path, 1, payload=b"")
    r = _run(tmp_path)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "STALE" in r.stdout and "floor" in r.stdout


_BACKUP_SH = pathlib.Path(__file__).resolve().parents[2] / "deploy" / "backup.sh"


def test_backup_sh_never_leaves_a_failed_dump_as_the_newest_file():
    """The script writes to `.part` and renames only a completed stream, with
    a trap that removes the partial on any exit. Asserted on the source: a
    dump that is opened as `> "$OUT"` exists — 20 bytes, fresh — the instant
    pg_dump fails."""
    src = _BACKUP_SH.read_text(encoding="utf-8")
    code = "\n".join(l for l in src.splitlines() if not l.lstrip().startswith("#"))
    assert 'PART="$OUT.part"' in code
    assert '| gzip | seal > "$PART"' in code, "the pipeline writes straight to $OUT again, or unsealed"
    assert '> "$OUT"' not in code
    assert 'mv -f "$PART" "$OUT"' in src
    assert 'rm -f "$PART"' in code and "trap " in code
    assert "set -euo pipefail" in src, "without pipefail a failed pg_dump is a success"


def test_a_plain_gzip_dump_is_stale_because_it_is_not_encrypted(tmp_path):
    """#557 · backup.sh seals every dump since the owner's decision of 2026-10-17. A plain `.sql.gz` that is the
    newest file means an unsealed dump was written after that (an old script, a hand `pg_dump`): the check says so."""
    p = tmp_path / "foxy_20260921T031502Z.sql.gz"
    p.write_bytes(gzip.compress(b"-- PostgreSQL database dump\n" + os.urandom(6000)))
    t = (_NOW - timedelta(hours=1)).timestamp()
    os.utime(p, (t, t))
    _plant(tmp_path, 30, stamp="20260920T031502Z")
    r = _run(tmp_path)
    assert r.returncode == 1, r.stdout + r.stderr
    assert "foxy_20260921T031502Z.sql.gz " in r.stdout and "not encrypted" in r.stdout, r.stdout


def test_a_sealed_name_that_is_not_openpgp_is_stale(tmp_path):
    p = _plant(tmp_path, 1)
    p.write_bytes(b"x" * 8192)
    r = _run(tmp_path)
    assert r.returncode == 1 and "not an OpenPGP encrypted file" in r.stdout, r.stdout


def test_an_older_plain_dump_beside_a_newer_sealed_one_reads_ok(tmp_path):
    """The dumps written before #557 age out over 14 days; while the newest is sealed, they change nothing."""
    p = tmp_path / "foxy_20260918T031502Z.sql.gz"
    p.write_bytes(gzip.compress(os.urandom(6000)))
    t = (_NOW - timedelta(hours=60)).timestamp()
    os.utime(p, (t, t))
    _plant(tmp_path, 3)
    r = _run(tmp_path)
    assert r.returncode == 0 and "foxy_20260919T031502Z.sql.gz.gpg" in r.stdout, r.stdout


def _damaged(whole: bytes) -> dict[str, bytes]:
    """The same sealed stream cut short or grown after backup.sh renamed it into place. 0xCB has the high bit set and
    reads as a literal-data header (tag 11) with nothing after it: damage, decided before any tag is judged."""
    return {"cut by one byte": whole[:-1], "cut in half": whole[:len(whole) // 2], "one byte appended": whole + b"\x00",
            "a stray literal header appended": whole + b"\xcb"}


def test_a_sealed_dump_cut_off_or_grown_after_it_was_written_is_damaged(tmp_path):
    """#557 rework · the gzip trailer check moved into backup.sh, which can decrypt, and the check read one byte, so a
    sealed dump cut short or grown after it was written read `ok`. The check walks the OpenPGP packet lengths from the
    first byte (never the key) and the walk must land on the last one. Hand-built partial lengths here; real gpg
    output in test_backup_script.py."""
    whole = _partial_sealed()
    assert len(whole) // 2 > 4096, "the fixture's half is under the size floor, which would answer first"
    p = tmp_path / "foxy_20260921T031502Z.sql.gz.gpg"
    t = (_NOW - timedelta(hours=1)).timestamp()
    for name, data in _damaged(whole).items():
        p.write_bytes(data)
        os.utime(p, (t, t))
        r = _run(tmp_path)
        assert r.returncode == 1 and "cut off or damaged" in r.stdout, (name, r.stdout)
    p.write_bytes(whole)
    os.utime(p, (t, t))
    r = _run(tmp_path)
    assert r.returncode == 0 and " ok" in r.stdout, r.stdout


def _odd_shapes(tmp_path) -> list:
    """An AEAD packet (tag 20) in place of SEIPD; 3,000 tiny packets before a small encrypted-data one; an
    old-format packet of indeterminate length."""
    files = []
    for name, data in (("aead", _partial_sealed(tag=0xD4)),
                       ("tiny", _SKESK + os.urandom(13) + b"\xc0\x00" * 3000 + b"\xd2\x05" + os.urandom(5)),
                       ("indeterminate", _SKESK + os.urandom(13) + b"\xa7" + os.urandom(6000))):
        files.append(tmp_path / f"{name}.sql.gz.gpg")
        files[-1].write_bytes(data)
    return files


def test_the_walk_counts_an_aead_packet_as_encrypted_has_a_bound_and_wants_a_stated_end(tmp_path, monkeypatch):
    """An AEAD packet (tag 20) counts as encrypted, as SEIPD (tag 18) does, so a gpg that writes one reads sealed; the
    walk is not tag-agnostic since rework 2 (a top-level tag 8 or 11 is refused: the not-encrypted test). Bounded: a
    file with more length headers than MAX_OPENPGP_HEADERS is a problem, never `ok`. An old-format packet of
    indeterminate length runs to the end of the file whatever was cut, so it is a problem too."""
    from app import backup_check as app_check
    aead, tiny, indeterminate = _odd_shapes(tmp_path)
    judge = lambda p: app_check.dump_problem(p, p.stat().st_size)  # noqa: E731
    assert judge(aead) is None
    assert judge(tiny) is None, "3,002 headers is far under the real bound"
    assert "indeterminate length" in (judge(indeterminate) or "")
    monkeypatch.setattr(app_check, "MAX_OPENPGP_HEADERS", 100)
    assert "not walked to the end" in (judge(tiny) or "")


def _packet(tag: int, body: bytes, old: bool = False) -> bytes:
    """One OpenPGP packet with a four- or five-octet length: new format, or old (tag in bits 5 to 2)."""
    if old:
        return bytes([0x80 | (tag << 2) | 2]) + len(body).to_bytes(4, "big") + body
    return bytes([0xC0 | tag, 0xFF]) + len(body).to_bytes(4, "big") + body


def test_a_session_packet_over_plain_packets_is_not_encrypted(tmp_path):
    """#557 rework 2 · the walk took any well-framed packets after the session-key packet, so a SKESK header followed
    by a literal-data packet (tag 11) holding plain SQL walked to the end and read sealed. A sealed dump holds an
    encrypted-data packet (tag 9, 18 or 20) after the first SKESK, and a top-level literal-data (tag 11) or
    compressed (tag 8) packet is "not encrypted". Rework 3: the tags are judged only once the walk has landed on the
    last byte; a sealed stream with a stray literal header after it is damage (`_damaged`). Both copies."""
    from app import backup_check as app_check
    sql = b"-- PostgreSQL database dump\n" + b"INSERT INTO audit_logs VALUES (1);\n" * 300
    head = _SKESK + os.urandom(13)
    shapes = {
        "literal": head + _packet(11, b"b\x00\x00\x00\x00\x00" + sql),
        "old-format literal": head + _packet(11, b"b\x00\x00\x00\x00\x00" + sql, old=True),
        "compressed": head + _packet(8, b"\x01" + os.urandom(6000)),
        "no encrypted packet": head + _packet(10, b"PGP") + b"\xc0\x00" * 3000,
    }
    host = _host()
    for name, data in shapes.items():
        p = tmp_path / f"foxy_{abs(hash(name))}.sql.gz.gpg"
        p.write_bytes(data)
        verdicts = {check.dump_problem(p, len(data)) for check in (app_check, host)}
        assert len(verdicts) == 1, (name, verdicts)
        assert "not encrypted" in (next(iter(verdicts)) or ""), (name, verdicts)


def _host():
    import importlib.util
    spec = importlib.util.spec_from_file_location("bc_twin_cost", _SCRIPT)
    host = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(host)
    return host


def test_a_walk_of_a_many_chunk_dump_reads_a_few_kb(tmp_path, monkeypatch):
    """#557 rework 2 · dump_problem runs on every admin /health and /alerts request, not only in the hourly worker.
    Through a buffered handle each seek past the 8 KiB buffer refilled it, so on gpg's 1 to 16 KiB chunks a call read
    most of the dump. Both checks open the dump unbuffered and read only the length headers: counted here at the raw
    file, as `io.open` would build it (raw for buffering=0, a BufferedReader over it otherwise)."""
    import io
    from app import backup_check as app_check
    p = tmp_path / "foxy_20260921T031502Z.sql.gz.gpg"
    p.write_bytes(_partial_sealed(chunks=400, exp=12))         # 400 chunks of 4 KiB: 1.6 MB
    size = p.stat().st_size
    got: list[int] = []
    real_open = io.open

    class Counting(io.FileIO):
        def read(self, n=-1):
            data = super().read(n)
            got.append(len(data or b""))
            return data

        def readinto(self, b):
            n = super().readinto(b)
            got.append(n or 0)
            return n

    def counting_open(file, mode="r", buffering=-1, *args, **kwargs):
        if str(file) != str(p):
            return real_open(file, mode, buffering, *args, **kwargs)
        raw = Counting(file, "rb")
        return raw if buffering == 0 else io.BufferedReader(raw)

    monkeypatch.setattr(io, "open", counting_open)
    for check in (app_check, _host()):
        got.clear()
        assert check.dump_problem(p, size) is None, check.__name__
        assert got, "the counter saw no read; the patch no longer reaches the check's open"
        assert sum(got) <= 4096, f"{check.__name__} read {sum(got)} of {size} bytes for one verdict"


def test_a_short_read_is_not_damage(tmp_path, monkeypatch):
    """#557 rework 3 · with buffering=0 one `read(n)` may return fewer than n bytes before the end of the file, and the
    walk took a short length header for a cut one. Both checks read exactly n (until n or the end): through a raw
    file that answers one byte a call, whole streams read whole (partial chunks with a two-octet last one; an
    old-format four-octet length; a five-octet length) and a cut one is still DAMAGED."""
    import io
    from app import backup_check as app_check
    long_lengths = _SKESK + os.urandom(13) + _packet(9, os.urandom(3000), old=True) + _packet(18, os.urandom(3000))
    shapes = {"partial chunks": _partial_sealed(), "four- and five-octet lengths": long_lengths}
    real_open = io.open
    paths = set()

    class OneByte(io.FileIO):
        def read(self, n=-1):
            return super().read(1 if n is None or n < 0 or n > 1 else n)

    def one_byte_open(file, mode="r", buffering=-1, *args, **kwargs):
        if str(file) not in paths:
            return real_open(file, mode, buffering, *args, **kwargs)
        raw = OneByte(file, "rb")
        return raw if buffering == 0 else io.BufferedReader(raw)

    monkeypatch.setattr(io, "open", one_byte_open)
    host = _host()
    for name, data in shapes.items():
        for label, body, want in (("whole", data, None), ("cut by one byte", data[:-1], app_check.DAMAGED)):
            p = tmp_path / f"foxy_{abs(hash(name + label))}.sql.gz.gpg"
            p.write_bytes(body)
            paths.add(str(p))
            for check in (app_check, host):
                assert check.dump_problem(p, len(body)) == want, (name, label, check.__name__)


def test_the_app_module_exports_only_names_it_defines():
    """`__all__` is the app check's public list. #557 renamed DUMP_GLOB to DUMP_GLOBS and the list kept the old
    name, so `from app.backup_check import *` raised AttributeError."""
    from app import backup_check as app_check
    missing = [n for n in app_check.__all__ if not hasattr(app_check, n)]
    assert not missing, f"__all__ names what the module does not define: {missing}"
    assert {"DUMP_GLOBS", "SKESK_TAGS", "MIN_DUMP_BYTES"} <= set(app_check.__all__)


def test_the_host_twin_judges_each_file_as_the_app_does(tmp_path):
    """The host script copies the app's dump rules (it runs on the VM without the app package): the names it reads,
    the packet tags, the size floor and the verdict. A change to one copy alone gives the cron line and the
    in-container alarm two answers for one file."""
    import importlib.util
    from app import backup_check as app_check
    spec = importlib.util.spec_from_file_location("bc_twin", _SCRIPT)
    host = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(host)
    for name in ("DUMP_GLOBS", "SKESK_TAGS", "MIN_DUMP_BYTES", "MAX_OPENPGP_HEADERS", "DAMAGED", "ENCRYPTED_TAGS",
                 "PLAIN_TAGS", "NOT_SEALED"):
        assert getattr(host, name) == getattr(app_check, name), f"{name} differs between the two copies"
    plain = tmp_path / "foxy_20260921T031502Z.sql.gz"
    plain.write_bytes(gzip.compress(os.urandom(6000)))
    empty = _plant(tmp_path, 1, stamp="20260918T031502Z", payload=b"")
    junk = _plant(tmp_path, 1, stamp="20260917T031502Z")
    junk.write_bytes(b"x" * 8192)
    files = [_plant(tmp_path, 1), plain, empty, junk, *_odd_shapes(tmp_path)]
    partial = _partial_sealed()
    for i, data in enumerate([partial, *_damaged(partial).values()]):
        files.append(tmp_path / f"foxy_2026091{i}T031502Z.sql.gz.gpg")
        files[-1].write_bytes(data)
    for p in files:
        size = p.stat().st_size
        assert host.dump_problem(p, size) == app_check.dump_problem(p, size), p.name
    assert host.newest_dump(tmp_path) == app_check.newest_dump(tmp_path)
