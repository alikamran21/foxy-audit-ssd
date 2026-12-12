"""#309 · backup missed: the newest dump's age is on the health page, and staff
hear about a gap once.

Nothing watched the nightly `deploy/backup.sh` dump or the GCP disk snapshot; a
skipped night was invisible unless someone listed the artefacts inside the
retention window. The signal reads the filesystem the containers can see (a
read-only mount of deploy/backups) and the marker the host's read-only gcloud
check writes; no GCP right is involved anywhere.

Clock control is by planting: the dump's mtime and the marker's timestamp are
written explicitly with `os.utime` / a literal line — relative to a `now` taken
INSIDE the test (`_ago`), never at import (#400): a module-level constant made the
40-hour dump older by however long the run had been going, and the `< 40 h + 60 s`
bound failed after any prefix longer than a minute.
"""
from __future__ import annotations

import gzip
import os
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from app import backup_check
from app import email as email_mod
from app.config import get_settings
from app.db import SessionLocal
from app.models import StaffNotification

def _ago(hours: float) -> datetime:
    """`hours` before the moment the test asks — 40 is past the 36 h threshold,
    2 is this morning's dump. A function, not a constant (#400)."""
    return datetime.now(timezone.utc) - timedelta(hours=hours)


#: #557 · the first two bytes of an OpenPGP symmetric-key session packet as gpg writes it. The check never decrypts:
#: it reads the packet tag and walks the packet lengths to the end of the file, so a planted dump needs whole
#: packets, not real ciphertext (backup.sh's own tests seal real dumps with gpg).
_SKESK = b"\x8c\x0d"


def _plant_dump(backup_dir, when, stamp="20260919T031502Z", payload=None):
    """A sealed dump as backup.sh names it since #557: the session packet, then one encrypted-data packet whose length
    is stated (review: mtime alone is not a backup). `payload=b""` plants a file with nothing in it, what a failed
    dump would leave."""
    p = backup_dir / f"foxy_{stamp}.sql.gz.gpg"
    if payload is None:
        body = os.urandom(6000)
        p.write_bytes(_SKESK + os.urandom(13) + b"\xd2\xff" + len(body).to_bytes(4, "big") + body)
    else:
        p.write_bytes(_SKESK + payload)
    os.utime(p, (when.timestamp(), when.timestamp()))
    return p


def _plant_marker(backup_dir, when):
    (backup_dir / backup_check.SNAPSHOT_MARKER).write_text(when.isoformat() + "\n", encoding="utf-8")


def _configure(monkeypatch, backup_dir):
    s = get_settings()
    monkeypatch.setattr(s, "backup_dir", str(backup_dir) if backup_dir is not None else "")
    return s


def _beat():
    db = SessionLocal()
    try:
        db.execute(text("INSERT INTO worker_heartbeat (id, beat_at) VALUES (1, now())"
                        " ON CONFLICT (id) DO UPDATE SET beat_at = now()"))
        db.commit()
    finally:
        db.close()


def _health(make_staff, staff_login):
    _beat()
    s = make_staff()
    c = staff_login(s["email"], s["password"])
    return c, c.get("/admin/v1/health").json()


# ── the signal, through the route ───────────────────────────────────────────

def test_a_dump_older_than_36h_reads_stale_and_degrades_overall(
        tmp_path, make_staff, staff_login, monkeypatch):
    """THE ENTRY'S CASE. At HEAD the health payload had no `backup` key at all."""
    _configure(monkeypatch, tmp_path)
    _plant_dump(tmp_path, _ago(40))
    c, h = _health(make_staff, staff_login)
    b = h["backup"]
    assert b["status"] == "stale", b
    assert b["newest_dump"] == "foxy_20260919T031502Z.sql.gz.gpg"
    assert b["dump_stale"] is True
    assert 40 * 3600 - 5 < b["dump_age_seconds"] < 40 * 3600 + 60
    assert b["stale_after_seconds"] == 129600
    assert b["snapshot_at"] is None and b["snapshot_stale"] is None, \
        "no marker means not measured, never fresh"
    assert h["status"] == "degraded"
    ids = {i["id"]: i for i in c.get("/admin/v1/alerts").json()["items"]}
    assert "backup.stale" in ids, sorted(ids)
    assert ids["backup.stale"]["level"] == "critical"
    assert "foxy_20260919T031502Z.sql.gz.gpg" in ids["backup.stale"]["detail"]


def test_a_fresh_dump_reads_ok(tmp_path, make_staff, staff_login, monkeypatch):
    _configure(monkeypatch, tmp_path)
    _plant_dump(tmp_path, _ago(40), stamp="20260919T031502Z")
    _plant_dump(tmp_path, _ago(2), stamp="20260921T031502Z")
    _, h = _health(make_staff, staff_login)
    b = h["backup"]
    assert b["status"] == "ok", b
    assert b["newest_dump"] == "foxy_20260921T031502Z.sql.gz.gpg", "the newest by mtime, not the first"
    assert h["status"] == "ok"


def test_a_configured_directory_with_no_dump_is_a_missed_backup(
        tmp_path, make_staff, staff_login, monkeypatch):
    _configure(monkeypatch, tmp_path)
    _, h = _health(make_staff, staff_login)
    b = h["backup"]
    assert b["status"] == "stale" and b["newest_dump"] is None and b["dump_stale"] is True, b
    assert h["status"] == "degraded"


def test_an_unset_backup_dir_is_reported_as_unconfigured_not_ok(
        make_staff, staff_login, monkeypatch):
    """The default. A deployment that has not mounted deploy/backups has not
    promised the check; the page says `unconfigured` and Overall is not
    degraded by it — and it must not say ok either."""
    _configure(monkeypatch, None)
    _, h = _health(make_staff, staff_login)
    b = h["backup"]
    assert b["status"] == "unconfigured" and b["dir"] is None, b
    assert h["status"] == "ok"


def test_the_snapshot_marker_is_read_and_can_be_the_stale_side(
        tmp_path, make_staff, staff_login, monkeypatch):
    """A fresh dump and a 40-hour-old snapshot marker: the dump side is fine,
    the platform's schedule is the thing that stopped, and the page says which."""
    _configure(monkeypatch, tmp_path)
    _plant_dump(tmp_path, _ago(2))
    _plant_marker(tmp_path, _ago(40))
    c, h = _health(make_staff, staff_login)
    b = h["backup"]
    assert b["status"] == "stale", b
    assert b["dump_stale"] is False and b["snapshot_stale"] is True
    assert b["snapshot_at"] is not None
    detail = next(i for i in c.get("/admin/v1/alerts").json()["items"]
                  if i["id"] == "backup.stale")["detail"]
    assert "newest snapshot at" in detail and "newest dump" not in detail


def test_a_malformed_marker_is_not_measured_rather_than_fresh(
        tmp_path, make_staff, staff_login, monkeypatch):
    _configure(monkeypatch, tmp_path)
    _plant_dump(tmp_path, _ago(2))
    (tmp_path / backup_check.SNAPSHOT_MARKER).write_text("yesterday\n", encoding="utf-8")
    _, h = _health(make_staff, staff_login)
    b = h["backup"]
    assert b["snapshot_at"] is None and b["snapshot_stale"] is None, b
    assert b["status"] == "ok"


# ── once per gap ────────────────────────────────────────────────────────────

def test_staff_are_notified_once_per_gap_and_again_for_the_next(
        tmp_path, make_staff, monkeypatch):
    s = _configure(monkeypatch, tmp_path)
    monkeypatch.setattr(s, "alert_email", "ops@example.test")
    sent = []
    monkeypatch.setattr(email_mod, "send_email", lambda **kw: sent.append(kw) or True)   # #586: sent by notify
    staff = make_staff()
    _plant_dump(tmp_path, _ago(40))

    def rows():
        db = SessionLocal()
        try:
            return db.query(StaffNotification).filter(
                StaffNotification.target_type == "backup").all()
        finally:
            db.close()

    db = SessionLocal()
    try:
        assert backup_check.notify_if_backup_stale(db, s) is True
        assert backup_check.notify_if_backup_stale(db, s) is False, "paged twice for one gap"
    finally:
        db.close()
    first = rows()
    assert len(first) == 1 and str(first[0].staff_user_id) == staff["id"]
    assert first[0].title == "Backup missed" and first[0].level == "critical"
    assert "no nightly dump newer than 36 h" in first[0].body
    assert first[0].target_id == "dump:" + first[0].target_id[5:] and "|" not in first[0].target_id
    assert len(sent) == 1 and sent[0]["subject"] == "[Foxy Audit] backup missed"

    # the gap ends: last night's dump lands
    _plant_dump(tmp_path, _ago(2), stamp="20260921T031502Z")
    db = SessionLocal()
    try:
        assert backup_check.backup_status(s)["status"] == "ok"
        assert backup_check.notify_if_backup_stale(db, s) is False
    finally:
        db.close()

    # the next gap is a new key (a different newest dump) and a new notice.
    # 38 h, not 40: the key is the newest dump's instant, and the same instant
    # would be the same gap.
    fresh = tmp_path / "foxy_20260921T031502Z.sql.gz.gpg"
    os.utime(fresh, (_ago(38).timestamp(),) * 2)
    db = SessionLocal()
    try:
        assert backup_check.notify_if_backup_stale(db, s) is True
    finally:
        db.close()
    all_rows = rows()
    assert len(all_rows) == 2 and len({r.target_id for r in all_rows}) == 2
    assert len(sent) == 2


def test_the_worker_starts_the_check_thread():
    import inspect
    from app import worker
    src = inspect.getsource(worker.run_forever)
    assert "backup_check_loop" in src and "foxy-backup-check" in src


def test_the_loop_says_it_is_off_when_unconfigured(monkeypatch, caplog):
    """An unset BACKUP_DIR must be a logged decision, not a silent no-op."""
    import logging
    s = _configure(monkeypatch, None)
    with caplog.at_level(logging.WARNING, logger="foxy.backup"):
        backup_check.backup_check_loop({"flag": True}, s)
    assert any("Backup check OFF" in r.getMessage() for r in caplog.records)


# ── the compose wiring: the mount is read-only and both services carry it ───

def test_the_prod_compose_mounts_the_backups_read_only_in_both_app_services():
    import pathlib

    import yaml
    compose = pathlib.Path(__file__).resolve().parents[3] / "deploy" / "docker-compose.prod.yml"
    y = yaml.safe_load(compose.read_text(encoding="utf-8"))
    for svc in ("foxy-backend", "foxy-worker"):
        vols = y["services"][svc]["volumes"]
        assert "./backups:/backups:ro" in vols, f"{svc}: {vols}"
        env = y["services"][svc]["environment"]
        assert "BACKUP_DIR=/backups" in env, f"{svc} does not point BACKUP_DIR at the mount"
        assert not any(v.startswith("./backups:/backups") and not v.endswith(":ro") for v in vols), \
            "the backups mount must never be writable from a container"


# ── review findings on the first cut ────────────────────────────────────────

def test_a_fresh_empty_file_is_a_missed_backup_not_a_fresh_one(
        tmp_path, make_staff, staff_login, monkeypatch):
    """HIGH · `pg_dump | gzip > $OUT` with a failed pg_dump left a valid,
    20-byte gzip of nothing with this minute's mtime. At 27729a7 that read
    `backup: ok` for 36 hours. The size floor catches a file that small."""
    _configure(monkeypatch, tmp_path)
    p = _plant_dump(tmp_path, _ago(2), payload=b"")
    assert p.stat().st_size < 64, "the fixture is not the 20-byte case"
    c, h = _health(make_staff, staff_login)
    b = h["backup"]
    assert b["status"] == "stale" and b["dump_stale"] is True, b
    assert b["dump_problem"] and "floor" in b["dump_problem"], b
    assert h["status"] == "degraded"
    detail = next(i for i in c.get("/admin/v1/alerts").json()["items"]
                  if i["id"] == "backup.stale")["detail"]
    assert "floor" in detail


def test_a_big_sealed_name_that_is_not_openpgp_is_not_a_dump_either(
        tmp_path, make_staff, staff_login, monkeypatch):
    _configure(monkeypatch, tmp_path)
    p = tmp_path / "foxy_20260921T031502Z.sql.gz.gpg"
    p.write_bytes(b"x" * 8192)
    os.utime(p, (_ago(2).timestamp(),) * 2)
    _, h = _health(make_staff, staff_login)
    assert h["backup"]["dump_problem"] == "not an OpenPGP encrypted file", h["backup"]


def test_a_sealed_dump_cut_off_after_it_was_written_reads_stale(
        tmp_path, make_staff, staff_login, monkeypatch):
    """#557 rework · a sealed dump that lost its last byte after backup.sh renamed it into place is not a backup: the
    packet walk does not end at the end of the file, and the health page says so."""
    _configure(monkeypatch, tmp_path)
    p = _plant_dump(tmp_path, _ago(2), stamp="20260921T031502Z")
    p.write_bytes(p.read_bytes()[:-1])
    os.utime(p, (_ago(2).timestamp(),) * 2)
    _, h = _health(make_staff, staff_login)
    b = h["backup"]
    assert b["status"] == "stale" and b["dump_stale"] is True, b
    assert "cut off or damaged" in (b["dump_problem"] or ""), b


def test_a_newest_plain_gzip_dump_is_not_encrypted_and_pages(
        tmp_path, make_staff, staff_login, monkeypatch):
    """#557 · backup.sh seals every dump since 2026-10-17 (and checks, before the rename, that it decrypts to a whole
    gzip stream, which is where the old trailer check went). A plain `.sql.gz` newer than every sealed one was written
    unsealed: the health page and the pager say so."""
    _configure(monkeypatch, tmp_path)
    _plant_dump(tmp_path, _ago(30), stamp="20260920T031502Z")
    p = tmp_path / "foxy_20260921T031502Z.sql.gz"
    p.write_bytes(gzip.compress(b"-- PostgreSQL database dump\n" + os.urandom(6000)))
    os.utime(p, (_ago(2).timestamp(),) * 2)
    _, h = _health(make_staff, staff_login)
    b = h["backup"]
    assert b["newest_dump"] == "foxy_20260921T031502Z.sql.gz" and b["dump_stale"] is True, b
    assert "not encrypted" in (b["dump_problem"] or ""), b


def test_an_older_plain_dump_beside_a_newer_sealed_one_reads_ok(
        tmp_path, make_staff, staff_login, monkeypatch):
    """The plain dumps written before #557 age out over 14 days; while the newest is sealed they change nothing."""
    _configure(monkeypatch, tmp_path)
    p = tmp_path / "foxy_20260918T031502Z.sql.gz"
    p.write_bytes(gzip.compress(os.urandom(6000)))
    os.utime(p, (_ago(60).timestamp(),) * 2)
    _plant_dump(tmp_path, _ago(2), stamp="20260921T031502Z")
    _, h = _health(make_staff, staff_login)
    assert h["backup"]["status"] == "ok" and h["backup"]["newest_dump"].endswith(".sql.gz.gpg"), h["backup"]


def test_once_per_gap_holds_when_no_staff_wants_system_notifications(
        tmp_path, make_staff, monkeypatch):
    """MEDIUM · the dedup used to be keyed on the staff_notifications rows the
    page created; with every staff member's `notify_system` off, `broadcast`
    writes none, and ALERT_EMAIL went out every sweep. The marker is now a
    platform_config row written whether or not anyone is notified."""
    s = _configure(monkeypatch, tmp_path)
    monkeypatch.setattr(s, "alert_email", "ops@example.test")
    sent = []
    monkeypatch.setattr(email_mod, "send_email", lambda **kw: sent.append(kw) or True)   # #586: sent by notify
    staff = make_staff()
    db = SessionLocal()
    try:
        from app.models import StaffUser
        import uuid as _u
        db.get(StaffUser, _u.UUID(staff["id"])).preferences = {"notify_system": False}
        db.commit()
    finally:
        db.close()
    _plant_dump(tmp_path, _ago(40))
    for i in range(3):
        db = SessionLocal()
        try:
            got = backup_check.notify_if_backup_stale(db, s)
        finally:
            db.close()
        assert got is (i == 0), f"pass {i}: {got}"
    assert len(sent) == 1, f"ALERT_EMAIL sent {len(sent)} times for one gap"
    db = SessionLocal()
    try:
        assert db.query(StaffNotification).count() == 0, "nobody wanted one, none was written"
        from app.platform_config import get_marker
        assert (get_marker(db, backup_check.DUMP_GAP_MARKER) or "").startswith("dump:")
    finally:
        db.close()


def test_the_two_sides_are_keyed_separately(tmp_path, make_staff, monkeypatch):
    """A continuing dump gap must not re-page every day the snapshot marker
    advances (and the other way round): each side has its own marker."""
    s = _configure(monkeypatch, tmp_path)
    make_staff()
    _plant_dump(tmp_path, _ago(40))
    _plant_marker(tmp_path, _ago(2))          # snapshot side fine

    def page():
        db = SessionLocal()
        try:
            return backup_check.notify_if_backup_stale(db, s)
        finally:
            db.close()

    def keys():
        db = SessionLocal()
        try:
            return sorted(r.target_id for r in db.query(StaffNotification).all())
        finally:
            db.close()

    assert page() is True and page() is False
    assert len(keys()) == 1 and keys()[0].startswith("dump:")
    # the snapshot schedule keeps running: the marker advances, the dump gap continues
    _plant_marker(tmp_path, _ago(1))
    assert page() is False, "the snapshot advancing re-paged the same dump gap"
    # now the snapshot side stops too: that is a second incident, one more page
    _plant_marker(tmp_path, _ago(40))
    assert page() is True and page() is False
    assert [k[:5] for k in keys()] == ["dump:", "snap:"]
