"""#412 (IriusRisk IR-4) — the customer's API key is not at rest in the spool.

Up to 1.17.0 every ``spool_events`` row carried the key in plaintext, so
``~/.foxy-audit/spool.sqlite3`` and every backup of it held a live credential;
the one protection, ``os.chmod(path, 0o600)`` inside ``except OSError: pass``,
is a no-op on Windows. These are the attacks: open the file and look for the
key — in the rows, and in the raw bytes of the database, its WAL and its SHM,
because a value blanked by an UPDATE can survive in a page's free space.

And the two cardinal rules the fix could break by accident, each pinned:

  * NEVER LOSE EVIDENCE — a row is sent under exactly the pair it was enqueued
    under or KEPT; a row a still-running 1.17 process owns keeps the plaintext
    that process sends it with; rows nobody holds cannot fill the cap for the
    pairs that are live; an interrupted or failed compaction is retried and
    reported, not forgotten.
  * NEVER BREAK THE HOST — no VACUUM on an open (which may be the customer's
    thread), and the Windows hardening cannot raise into the process.

Run with:  cd sdk && python -m pytest tests/test_spool_key_at_rest.py -q
"""

from __future__ import annotations

import ast
import atexit
import hashlib
import json
import logging
import os
import sqlite3
import subprocess
import sys
import threading
import time
import uuid

import pytest

from foxy_audit import cli, dispatch, spool as spool_mod
from foxy_audit.config import FoxyConfig
from foxy_audit.spool import EventSpool, SpoolFull

BASE = "http://127.0.0.1:8000"
ENDPOINT = BASE + "/v1/logs/batch"


def _fake_key() -> str:
    """Shaped like a real key, obviously not one, and unique per call — the
    set of keys a process holds is process-wide, so a key another test already
    held would make "not held" untestable."""
    return f"foxy_sk_TESTONLY{uuid.uuid4().hex}"


def _event(event_id: str) -> dict:
    return {"event_id": event_id, "client_id": "c-test"}


class _Accepted:
    """The 202 a healthy ingest returns: the backend's acknowledgement, one receipt naming each event posted
    (`routers/logs.py`, `ingest_batch`). Since #414 a reply that names no event delivers nothing, so the fake
    is built from the batch it answers. Enough surface for ``_flush_spool``."""

    status_code = 202
    text = ""
    ok = True
    headers = {"Content-Type": "application/json"}

    def __init__(self, body=()):
        self._body = list(body or ())

    def json(self):
        return {"status": "pending", "count": len(self._body),
                "receipts": [{"event_id": event.get("event_id"), "status": "accepted"}
                             for event in self._body]}

    def raise_for_status(self):
        return None


@pytest.fixture
def dispatcher():
    made = []

    def build():
        d = dispatch.AsyncDispatcher()
        made.append(d)
        return d

    yield build
    for d in made:
        d._shutdown = True
        d._paths.clear()
        atexit.unregister(d.flush)


def _spool_bytes(path: str) -> bytes:
    """Everything SQLite has on disk for this spool, as one byte string."""
    blob = b""
    for suffix in ("", "-wal", "-shm", "-journal"):
        if os.path.exists(path + suffix):
            with open(path + suffix, "rb") as handle:
                blob += handle.read()
    return blob


def _write_1_17_spool(path: str, rows: list[tuple[str, str, str]]) -> None:
    """A spool exactly as 1.17.0 left it: the original CREATE plus the three
    columns added since, each row holding its key in plaintext."""
    conn = sqlite3.connect(path)
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS spool_events (
                event_id TEXT PRIMARY KEY,
                endpoint TEXT NOT NULL,
                api_key TEXT NOT NULL,
                client_id TEXT NOT NULL,
                client_seq INTEGER NOT NULL,
                payload TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at REAL NOT NULL DEFAULT 0,
                last_error TEXT,
                enqueued_at REAL NOT NULL DEFAULT 0,
                leased_until REAL NOT NULL DEFAULT 0,
                leased_by TEXT NOT NULL DEFAULT ''
            );
            """
        )
        _insert_as_1_17(conn, rows)
    finally:
        conn.close()


def _insert_as_1_17(conn, rows) -> None:
    """What a 1.17.0 ``enqueue`` writes — the columns it knew about, nothing else."""
    for seq, (event_id, endpoint, key) in enumerate(rows, start=1):
        conn.execute(
            "INSERT INTO spool_events(event_id, endpoint, api_key, client_id, "
            "client_seq, payload) VALUES (?, ?, ?, ?, ?, ?)",
            (event_id, endpoint, key, "c-test", seq,
             json.dumps(_event(event_id), sort_keys=True)))
    conn.commit()


def _rows(path: str) -> list[dict]:
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        return [dict(r) for r in conn.execute(
            "SELECT * FROM spool_events ORDER BY rowid")]
    finally:
        conn.close()


@pytest.fixture
def statements(monkeypatch):
    """Every SQL statement any EventSpool connection runs, in order."""
    seen: list[str] = []
    real_connect = EventSpool._connect

    def traced(self):
        conn = real_connect(self)
        conn.set_trace_callback(seen.append)
        return conn

    monkeypatch.setattr(EventSpool, "_connect", traced)
    return seen


def _vacuums(seen: list[str]) -> int:
    return sum(1 for s in seen if s.strip().upper().startswith("VACUUM"))


# ── #473 · what this platform's SQLite does with the space it frees ─────────
#
# Ubuntu builds SQLite with SQLITE_SECURE_DELETE, and CI's runner behaves as
# that build does: every connection zeroes what it frees, so the old key bytes
# that some tests here look for in freed space are already gone there. Those tests ask
# `_secure_delete_on()` and assert the safer outcome when it is on: no copy of
# the key at all. SPOOL_TEST_SECURE_DELETE=on|off forces the pragma on every
# connection this process opens, the SDK's and the tests' own, so one machine
# can run this file both ways; unset, the platform's own default stands.

_FORCED_SECURE_DELETE = os.environ.get("SPOOL_TEST_SECURE_DELETE", "").strip().lower()
if _FORCED_SECURE_DELETE not in ("", "on", "off"):
    raise ValueError(f"SPOOL_TEST_SECURE_DELETE is on or off, not {_FORCED_SECURE_DELETE!r}")


@pytest.fixture(autouse=True)
def _secure_delete_as_forced(monkeypatch):
    if not _FORCED_SECURE_DELETE:
        return
    real_connect = sqlite3.connect

    def connect(*args, **kwargs):
        conn = real_connect(*args, **kwargs)
        conn.execute(f"PRAGMA secure_delete = {_FORCED_SECURE_DELETE}")
        return conn

    monkeypatch.setattr(sqlite3, "connect", connect)


def _secure_delete_on() -> bool:
    """Whether a connection opened now zeroes what it frees. Only 1 is ON:
    0 is off, and 2 (FAST) zeroes freed cells but not freed pages, so the case
    the tests pin can still arise under it."""
    conn = sqlite3.connect(":memory:")
    try:
        return conn.execute("PRAGMA secure_delete").fetchone()[0] == 1
    finally:
        conn.close()


def test_the_spools_own_connections_run_under_the_secure_delete_this_file_reads(tmp_path):
    """#473 · the branches below are only as good as `_secure_delete_on()`. It
    must describe the SDK's own connections, or a forced run would exercise
    the tests' connections alone. If the SDK ever sets the pragma itself (a
    product decision, not this file's), this fails first and says so."""
    conn = EventSpool(str(tmp_path / "pragma.sqlite3"))._connect()
    try:
        seen = conn.execute("PRAGMA secure_delete").fetchone()[0]
    finally:
        conn.close()
    assert (seen == 1) == _secure_delete_on(), f"the spool's connection reads secure_delete={seen}"
    if _FORCED_SECURE_DELETE:
        assert _secure_delete_on() == (_FORCED_SECURE_DELETE == "on"), "the forced value did not take"


def test_every_secure_delete_branch_asserts_on_both_sides():
    """#473 · where the case a test pins cannot arise, the test still asserts
    the outcome that holds instead, or skips saying why. A side that asserts
    nothing would pass there by proving nothing."""
    with open(__file__, encoding="utf-8") as handle:
        tree = ast.parse(handle.read())
    branches = [node for node in ast.walk(tree) if isinstance(node, ast.If)
                and isinstance(node.test, ast.Call)
                and getattr(node.test.func, "id", "") == "_secure_delete_on"]
    assert len(branches) >= 3, f"only {len(branches)} secure_delete branches; three tests read it"
    for node in branches:
        for side, body in (("on", node.body), ("off", node.orelse)):
            found = [n for stmt in body for n in ast.walk(stmt)]
            asserts = [n for n in found if isinstance(n, ast.Assert)
                       and not isinstance(n.test, ast.Constant)]
            skips = [n for n in found if isinstance(n, ast.Call) and n.args
                     and ast.unparse(n.func) == "pytest.skip"]
            assert asserts or skips, f"line {node.lineno}: the {side} side asserts nothing"


# ── the key is not at rest ──────────────────────────────────────────────────

def test_an_enqueued_row_does_not_hold_the_key(tmp_path):
    """THE ATTACK: read the spool file the way anyone with a backup could."""
    key = _fake_key()
    path = str(tmp_path / "at-rest.sqlite3")
    spool = EventSpool(path)
    for n in range(3):
        spool.enqueue(ENDPOINT, key, _event(f"evt-at-rest-{n}"))

    rows = _rows(path)
    assert len(rows) == 3
    for row in rows:
        assert all(key not in str(value) for value in row.values()), row
        assert row["api_key"] == ""
        assert row["key_ref"] == spool_mod.key_ref(ENDPOINT, key)
    assert key.encode() not in _spool_bytes(path)


def test_a_1_17_spool_is_scrubbed_and_compacted_and_loses_no_row(tmp_path):
    """The upgrade path, for a key this process holds. Every undelivered row
    survives; the key is gone from the rows at open and from the BYTES once the
    compaction the open recorded as owed has run."""
    key = _fake_key()
    path = str(tmp_path / "from-1-17.sqlite3")
    ids = [f"evt-upgrade-{n}" for n in range(40)]
    _write_1_17_spool(path, [(i, ENDPOINT, key) for i in ids])
    assert key.encode() in _spool_bytes(path)          # the finding, as shipped
    spool_mod.hold_key(ENDPOINT, key)

    spool = EventSpool(path)

    rows = _rows(path)
    assert [r["event_id"] for r in rows] == ids
    assert [r["client_seq"] for r in rows] == list(range(1, 41))
    assert all(r["api_key"] == "" for r in rows)
    assert all(r["key_ref"] == spool_mod.key_ref(ENDPOINT, key) for r in rows)
    assert spool.stats()["compaction_pending"]

    assert spool.compact_if_pending() == "compacted"
    assert not spool.stats()["compaction_pending"]
    assert key.encode() not in _spool_bytes(path)


# ── item 2 · a live 1.17 process's rows keep what it sends them with ────────

def test_rows_a_live_1_17_process_owns_keep_their_key(tmp_path):
    """🔴 The first scrub blanked EVERY plaintext row, so a 1.17 process still
    running on the shared spool POSTed its own rows with an empty bearer and
    401'd forever, while this process — not holding that key — never sent them
    either. A row is blanked only when this process can deliver it."""
    theirs, mine = _fake_key(), _fake_key()
    path = str(tmp_path / "shared.sqlite3")
    _write_1_17_spool(path, [("evt-theirs", ENDPOINT, theirs)])
    spool_mod.hold_key(ENDPOINT, mine)

    spool = EventSpool(path)
    spool.enqueue(ENDPOINT, mine, _event("evt-mine"))

    by_id = {r["event_id"]: r for r in _rows(path)}
    assert by_id["evt-theirs"]["api_key"] == theirs      # 1.17 can still send it
    assert by_id["evt-theirs"]["key_ref"] == spool_mod.key_ref(ENDPOINT, theirs)
    assert by_id["evt-mine"]["api_key"] == ""

    spool_mod.hold_key(ENDPOINT, theirs)                  # its owner upgrades
    EventSpool(path)
    assert {r["event_id"]: r for r in _rows(path)}["evt-theirs"]["api_key"] == ""


# ── items 3 and 4 · no VACUUM on an open; compaction is owed, not probed ────

def test_no_open_ever_vacuums_even_with_a_1_17_writer_alongside(tmp_path, statements):
    """The old gate asked "are there plaintext rows?", and a 1.17 writer keeps
    making some — so an exclusive whole-file VACUUM ran on EVERY open, and an
    open may be ``FoxyClient.__init__`` or a ``submit`` on the customer's
    thread (2.90 s at the row cap, measured)."""
    key = _fake_key()
    path = str(tmp_path / "writer.sqlite3")
    _write_1_17_spool(path, [("evt-0", ENDPOINT, key)])
    spool_mod.hold_key(ENDPOINT, key)
    for n in range(1, 6):
        EventSpool(path)
        conn = sqlite3.connect(path)
        try:
            _insert_as_1_17(conn, [(f"evt-{n}", ENDPOINT, key)])
        finally:
            conn.close()
    EventSpool(path)

    assert _vacuums(statements) == 0
    assert all(r["api_key"] == "" for r in _rows(path))


def test_compaction_is_rate_limited_by_a_persisted_marker(tmp_path, statements):
    """Blanking that keeps happening makes compaction due at most once per
    ``COMPACT_RETRY_SECONDS`` — recorded in the file, so every process sharing
    it keeps the same clock."""
    key = _fake_key()
    path = str(tmp_path / "rate.sqlite3")
    _write_1_17_spool(path, [("evt-0", ENDPOINT, key)])
    spool_mod.hold_key(ENDPOINT, key)
    spool = EventSpool(path)
    assert spool.compact_if_pending() == "compacted"
    assert spool.compact_if_pending() == "clean"

    conn = sqlite3.connect(path)
    try:
        _insert_as_1_17(conn, [("evt-1", ENDPOINT, key)])
    finally:
        conn.close()
    spool = EventSpool(path)                              # blanks evt-1
    assert spool.stats()["compaction_pending"]
    assert spool.compact_if_pending() == "deferred"
    assert EventSpool(path).compact_if_pending() == "deferred"
    assert _vacuums(statements) == 1
    assert spool.compact_if_pending(force=True) == "compacted"


def test_the_delivery_thread_is_where_compaction_runs(tmp_path, dispatcher):
    key = _fake_key()
    path = str(tmp_path / "thread.sqlite3")
    _write_1_17_spool(path, [("evt-0", ENDPOINT, key)])
    spool_mod.hold_key(ENDPOINT, key)
    EventSpool(path)
    d = dispatcher()
    d._compact_not_before = float("-inf")   # iris-b1c item 2's first delay is not this test's subject
    d._paths.add(path)
    d._compact()
    assert not EventSpool(path).stats()["compaction_pending"]


# ── item 5 · an interrupted or failed compaction is retried and reported ───

def test_a_kill_between_blanking_and_compacting_is_not_forgotten(tmp_path, dispatcher):
    """The blanking commit records the debt in the same transaction, so a
    process that dies before compacting leaves it owed — and said."""
    key = _fake_key()
    path = str(tmp_path / "killed.sqlite3")
    _write_1_17_spool(path, [("evt-0", ENDPOINT, key)])
    spool_mod.hold_key(ENDPOINT, key)
    EventSpool(path)                  # blanks, then the "process dies" here

    later = EventSpool(path)
    assert later.stats()["compaction_pending"]
    d = dispatcher()
    # #425 item 1 · said as a notice: the delivery thread pays it within the hour.
    notices = d.health({path})["notices"]
    assert any("may still hold old API keys" in n for n in notices), notices
    assert later.compact_if_pending() == "compacted"


class _VacuumFails:
    """A connection whose VACUUM raises something that is NOT OperationalError."""

    def __init__(self, conn):
        self._conn = conn

    def execute(self, sql, *args):
        if sql.strip().upper().startswith("VACUUM"):
            raise sqlite3.DatabaseError("database disk image is malformed")
        return self._conn.execute(sql, *args)

    def __enter__(self):
        self._conn.__enter__()
        return self

    def __exit__(self, *exc):
        return self._conn.__exit__(*exc)

    def __getattr__(self, name):
        return getattr(self._conn, name)


def test_a_failed_compaction_does_not_raise_and_stays_owed(tmp_path, monkeypatch,
                                                           dispatcher):
    key = _fake_key()
    path = str(tmp_path / "fails.sqlite3")
    _write_1_17_spool(path, [("evt-0", ENDPOINT, key)])
    spool_mod.hold_key(ENDPOINT, key)
    spool = EventSpool(path)
    real_connect = EventSpool._connect
    monkeypatch.setattr(EventSpool, "_connect",
                        lambda self: _VacuumFails(real_connect(self)))

    assert spool.compact_if_pending(force=True) == "failed"
    monkeypatch.undo()
    stats = EventSpool(path).stats()
    assert stats["compaction_pending"]
    assert "DatabaseError" in stats["compaction_error"]
    assert any("DatabaseError" in p for p in dispatcher().health({path})["problems"])


# ── item 6 · stranded rows cannot fill the cap for live ones ───────────────

def test_rows_nobody_holds_do_not_fill_the_cap_for_a_live_pair(tmp_path):
    """Counted over the whole file, a rotated key's backlog filled the cap for
    good: SpoolFull on every new event, AuditRequiredError forever. The cap is
    per pair, and a pair's OWN cap still refuses."""
    old_key, key = _fake_key(), _fake_key()
    path = str(tmp_path / "cap.sqlite3")
    _write_1_17_spool(path, [(f"evt-old-{n}", ENDPOINT, old_key) for n in range(3)])
    spool = EventSpool(path, max_rows=3)

    for n in range(3):
        spool.enqueue(ENDPOINT, key, _event(f"evt-new-{n}"))
    with pytest.raises(SpoolFull):
        spool.enqueue(ENDPOINT, key, _event("evt-new-over"))
    assert len(_rows(path)) == 6                           # nothing was evicted


def test_rows_another_key_owns_do_not_starve_this_keys_rows(tmp_path):
    """A row this process cannot send must not take a slot in ``due()``'s
    LIMIT, or a backlog under a rotated key blocks every new event forever."""
    old_key, key = _fake_key(), _fake_key()
    path = str(tmp_path / "starve.sqlite3")
    _write_1_17_spool(path, [(f"evt-orphan-{n}", ENDPOINT, old_key) for n in range(25)])
    spool = EventSpool(path)
    spool.enqueue(ENDPOINT, key, {"event_id": "evt-mine", "client_id": "c-mine"})

    rows = spool.due(limit=10)
    assert [r["event_id"] for r in rows] == ["evt-mine"]
    assert rows[0]["api_key"] == key


def test_the_operator_can_see_drain_and_rekey_a_stranded_backlog(
        tmp_path, monkeypatch, capsys):
    """What an operator does when the spool fills with rows no live process
    holds the key for. Nothing here deletes a row."""
    old_key, new_key = _fake_key(), _fake_key()
    path = str(tmp_path / "stranded.sqlite3")
    _write_1_17_spool(path, [(f"evt-old-{n}", ENDPOINT, old_key) for n in range(4)])
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setenv("FOXY_BACKEND_URL", BASE)
    monkeypatch.delenv("FOXY_OLD_API_KEY", raising=False)

    assert cli.main(["spool", "status", "--api-key", new_key]) == 0
    out = capsys.readouterr().out
    assert "4 row(s)" in out and "NOT the configured key" in out
    assert old_key not in out and new_key not in out

    # rekey moves nothing until the operator confirms the exact plan
    monkeypatch.setenv("FOXY_OLD_API_KEY", old_key)
    capsys.readouterr()
    assert cli.main(["spool", "rekey", "--api-key", new_key, "--same-org"]) == 2
    token = _confirm_token(capsys.readouterr().err)
    assert {r["key_ref"] for r in _rows(path)} == {spool_mod.key_ref(ENDPOINT, old_key)}
    assert cli.main(["spool", "rekey", "--api-key", new_key, "--same-org",
                     "--confirm", token]) == 0
    rows = _rows(path)
    assert len(rows) == 4
    assert {r["key_ref"] for r in rows} == {spool_mod.key_ref(ENDPOINT, new_key)}
    assert all(r["api_key"] == "" for r in rows)

    sent = []
    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post", staticmethod(
        lambda endpoint, api_key, body: (sent.append((endpoint, api_key, len(body))),
                                         _Accepted(body))[1]))
    assert cli.main(["spool", "drain", "--api-key", new_key]) == 0
    assert sent == [(ENDPOINT, new_key, 4)]
    assert _rows(path) == []


def _confirm_token(err: str) -> str:
    return err.split("--confirm", 1)[1].split()[0]


# ── gate 3, item 5 · an irreversible cross-tenant write needs the exact plan ─

def test_rekey_moves_nothing_on_a_flag_alone_or_a_wrong_plan(tmp_path, monkeypatch,
                                                            capsys):
    old_key, new_key = _fake_key(), _fake_key()
    path = str(tmp_path / "confirm.sqlite3")
    _write_1_17_spool(path, [(f"evt-{n}", ENDPOINT, old_key) for n in range(3)])
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setenv("FOXY_BACKEND_URL", BASE)
    monkeypatch.setenv("FOXY_OLD_API_KEY", old_key)
    EventSpool(path)                                     # fingerprint first
    before = _rows(path)

    assert cli.main(["spool", "rekey", "--api-key", new_key, "--same-org"]) == 2
    err = capsys.readouterr().err
    token = _confirm_token(err)
    old_ref = spool_mod.key_ref(ENDPOINT, old_key)
    new_ref = spool_mod.key_ref(ENDPOINT, new_key)
    assert token == f"3:{old_ref[:12]}:{new_ref[:12]}"
    assert "3 row(s)" in err and "cannot be removed" in err
    assert old_key not in err and new_key not in err
    assert cli.main(["spool", "rekey", "--api-key", new_key,
                     "--confirm", token]) == 2               # no --same-org
    assert cli.main(["spool", "rekey", "--api-key", new_key, "--same-org",
                     "--confirm", "3:000000000000:000000000000"]) == 2
    assert _rows(path) == before

    # The pair gained a row since the plan was printed: what was confirmed is
    # not what would move.
    conn = sqlite3.connect(path)
    try:
        conn.execute(
            "INSERT INTO spool_events(event_id, endpoint, api_key, client_id, "
            "client_seq, payload) VALUES ('evt-late', ?, ?, 'c-test', 9, '{}')",
            (ENDPOINT, old_key))
        conn.commit()
    finally:
        conn.close()
    EventSpool(path)                                     # fingerprints evt-late
    assert cli.main(["spool", "rekey", "--api-key", new_key, "--same-org",
                     "--confirm", token]) == 2
    assert {r["key_ref"] for r in _rows(path)} == {old_ref}


def test_rekey_recounts_inside_the_moving_transaction(tmp_path):
    """The CLI counts, prints the plan, then moves — and a 1.17 writer can add
    a row between the count and the move. The move re-counts under its own
    write lock and moves nothing if the number is not the one confirmed."""
    old_key, new_key = _fake_key(), _fake_key()
    path = str(tmp_path / "recount.sqlite3")
    _write_1_17_spool(path, [(f"evt-{n}", ENDPOINT, old_key) for n in range(4)])
    spool = EventSpool(path)
    old_ref = spool_mod.key_ref(ENDPOINT, old_key)
    assert spool.pair_rows(old_ref) == 4

    with pytest.raises(ValueError, match="not the 3 confirmed"):
        spool.rekey(old_ref, ENDPOINT, new_key, expected=3)
    assert {r["key_ref"] for r in _rows(path)} == {old_ref}
    assert spool.rekey(old_ref, ENDPOINT, new_key, expected=4) == 4


# ── gate 3, item 7 · rekey leaves no old key behind in freed space ─────────

def test_rekey_leaves_no_trace_of_the_old_key(tmp_path, monkeypatch, capsys):
    """Rows under a key no process held still carry it in PLAINTEXT; rekey
    blanks them, and the short-lived CLI compacts before it exits rather than
    scheduling it for a delivery thread that will never run."""
    old_key, new_key = _fake_key(), _fake_key()
    path = str(tmp_path / "rekey-bytes.sqlite3")
    _write_1_17_spool(path, [(f"evt-{n}", ENDPOINT, old_key) for n in range(30)])
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setenv("FOXY_BACKEND_URL", BASE)
    monkeypatch.setenv("FOXY_OLD_API_KEY", old_key)
    assert old_key.encode() in _spool_bytes(path)

    assert cli.main(["spool", "rekey", "--api-key", new_key, "--same-org"]) == 2
    token = _confirm_token(capsys.readouterr().err)
    assert cli.main(["spool", "rekey", "--api-key", new_key, "--same-org",
                     "--confirm", token]) == 0

    assert len(_rows(path)) == 30
    assert old_key.encode() not in _spool_bytes(path)
    assert not EventSpool(path).stats()["compaction_pending"]


# ── gate 3, item 6 · drain can drain an opted-in endpoint ───────────────────

def test_drain_delivers_for_an_endpoint_the_operator_opted_in(tmp_path, monkeypatch,
                                                              capsys):
    key = _fake_key()
    lab = "http://lab.internal:8000"
    path = str(tmp_path / "optin.sqlite3")
    _write_1_17_spool(path, [(f"evt-{n}", lab + "/v1/logs/batch", key) for n in range(3)])
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setenv("FOXY_BACKEND_URL", lab)
    monkeypatch.setenv("FOXY_ALLOW_INSECURE", "1")
    sent = []
    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post", staticmethod(
        lambda endpoint, api_key, body: (sent.append(len(body)), _Accepted(body))[1]))

    assert cli.main(["spool", "drain", "--api-key", key]) == 0
    assert sent == [3]
    assert _rows(path) == []


# ── gate 3, item 4 · the file has a ceiling, and stats can see it ──────────

def test_the_file_has_a_ceiling_that_stranded_pairs_count_toward(tmp_path, dispatcher):
    """Per-pair alone, every new key got a fresh allowance and the file grew
    without limit. Two stranded pairs at a cap of 2 fill the ceiling of 4."""
    a, b, live = _fake_key(), _fake_key(), _fake_key()
    path = str(tmp_path / "ceiling.sqlite3")
    _write_1_17_spool(path, [("a1", ENDPOINT, a), ("a2", ENDPOINT, a),
                             ("b1", ENDPOINT, b), ("b2", ENDPOINT, b)])
    spool = EventSpool(path, max_rows=2)
    spool_mod.hold_key(ENDPOINT, live)

    with pytest.raises(SpoolFull) as refused:
        spool.enqueue(ENDPOINT, live, _event("evt-live"))
    assert refused.value.scope == "file" and refused.value.cap == 4
    stats = spool.stats()
    assert stats["file_full"] and stats["full"] and stats["file_max_rows"] == 4
    assert len(_rows(path)) == 4                         # nothing evicted
    d = dispatcher()
    d._spool_settings[path] = {"max_rows": 2, "receipt_ttl": None}
    assert any("ceiling" in p for p in d.health({path})["problems"])


def test_one_stranded_pair_at_its_cap_leaves_the_live_pair_its_allowance(tmp_path):
    old_key, live = _fake_key(), _fake_key()
    path = str(tmp_path / "one-stranded.sqlite3")
    _write_1_17_spool(path, [("o1", ENDPOINT, old_key), ("o2", ENDPOINT, old_key)])
    spool = EventSpool(path, max_rows=2)
    spool.enqueue(ENDPOINT, live, _event("n1"))
    spool.enqueue(ENDPOINT, live, _event("n2"))
    with pytest.raises(SpoolFull) as refused:
        spool.enqueue(ENDPOINT, live, _event("n3"))
    assert refused.value.scope == "pair"


# ── gate 3, item 8 · a loser's error does not outlive the winner ───────────

def test_a_concurrent_losers_error_is_not_reported_after_the_winner_compacted(
        tmp_path, monkeypatch):
    """Interleaved for real: the loser claims, the winner compacts inside the
    loser's window, then the loser's VACUUM fails and records its error. That
    error is about a debt already paid, and a later debt nobody has tried yet
    must not inherit it as "the last attempt failed"."""
    key = _fake_key()
    path = str(tmp_path / "race.sqlite3")
    _write_1_17_spool(path, [("evt-0", ENDPOINT, key)])
    spool_mod.hold_key(ENDPOINT, key)
    winner, loser = EventSpool(path), EventSpool(path)
    real_connect = EventSpool._connect

    def loser_connect(self):
        return _VacuumFails(real_connect(self))

    def mid_window(conn):
        if conn is not None:
            assert winner.compact_if_pending(force=True) == "compacted"

    monkeypatch.setattr(loser, "_connect", loser_connect.__get__(loser))
    assert loser.compact_if_pending(force=True, on_connection=mid_window) == "failed"
    assert EventSpool(path).stats()["compaction_error"] is None

    conn = sqlite3.connect(path)
    try:
        _insert_as_1_17(conn, [("evt-1", ENDPOINT, key)])
    finally:
        conn.close()
    stats = EventSpool(path).stats()                     # blanks evt-1: new debt
    assert stats["compaction_pending"]
    assert stats["compaction_error"] is None


# ── gate 3, item 3 · compaction never stands between exit and delivery ─────

def test_no_compaction_starts_once_shutdown_is_signalled(tmp_path, dispatcher):
    key = _fake_key()
    path = str(tmp_path / "shutdown.sqlite3")
    _write_1_17_spool(path, [("evt-0", ENDPOINT, key)])
    spool_mod.hold_key(ENDPOINT, key)
    EventSpool(path)
    d = dispatcher()
    d._paths.add(path)
    d._shutdown = True
    d._compact()
    assert EventSpool(path).stats()["compaction_pending"]


class _OnlyAnInterruptStopsIt:
    """A connection whose statements run slowly, and which IGNORES any progress
    handler the code under test installs.

    iris-b1b B5 gave the compaction connection an abort-on-shutdown progress
    handler, and SQLite allows ONE handler per connection: installed after this
    test's slowdown, the library's would replace it — the VACUUM would run at
    full speed and the handler, not the interrupt, would stop it. Swallowing
    the library's handler keeps this test proving exactly what it proved
    before B5: an in-flight VACUUM is stopped by ``flush()``'s ``interrupt()``.
    B5's own attack proves the handler, where no interrupt can help."""

    def __init__(self, conn):
        self._conn = conn
        conn.set_progress_handler(lambda: time.sleep(0.002) or 0, 200)

    def set_progress_handler(self, *_args, **_kwargs):
        pass

    def execute(self, sql, *args):
        return self._conn.execute(sql, *args)

    def __enter__(self):
        self._conn.__enter__()
        return self

    def __exit__(self, *exc):
        return self._conn.__exit__(*exc)

    def __getattr__(self, name):
        return getattr(self._conn, name)


def test_the_exit_drain_interrupts_an_in_flight_compaction(tmp_path, dispatcher,
                                                          monkeypatch):
    """A VACUUM holds the write lock; the at-exit drain's first ``due()`` needs
    it. Slowed here so the VACUUM would outlast the whole exit budget —
    ``flush()`` must interrupt it, not wait behind it. The connection ignores
    the library's own abort handler (see ``_OnlyAnInterruptStopsIt``), so the
    interrupt is the one thing that can stop it."""
    key = _fake_key()
    path = str(tmp_path / "exit.sqlite3")
    _write_1_17_spool(path, [(f"evt-{n}", ENDPOINT, key) for n in range(3000)])
    spool_mod.hold_key(ENDPOINT, key)
    while any(r["api_key"] for r in _rows(path)):
        EventSpool(path)                                 # migrate everything
    assert EventSpool(path).stats()["compaction_pending"]

    real_connect = EventSpool._connect

    def slow(self):
        # ONLY the compaction's thread: the drain must run at full speed, so
        # the time measured below is time spent waiting on the lock.
        conn = real_connect(self)
        if threading.current_thread() is worker:
            return _OnlyAnInterruptStopsIt(conn)
        return conn

    monkeypatch.setattr(EventSpool, "_connect", slow)
    d = dispatcher()
    d._compact_not_before = float("-inf")   # iris-b1c item 2's first delay is not this test's subject
    d._paths.add(path)
    d.exit_drain_seconds = 0.5
    # An instant backend: a real POST to a closed port costs ~2 s on Windows,
    # which is the bound's "one in-flight request", not the lock under test.
    monkeypatch.setattr(d, "_post", lambda endpoint, api_key, body: _Accepted(body))
    outcome = {}
    worker = threading.Thread(target=lambda: outcome.setdefault("r", d._compact()))
    worker.daemon = True
    worker.start()
    for _ in range(500):
        if d._compacting is not None:
            break
        time.sleep(0.01)
    assert d._compacting is not None, "the compaction never started"

    started = time.monotonic()
    d.flush()
    took = time.monotonic() - started
    worker.join(timeout=30)
    try:
        assert took < 2.0, f"flush waited {took:.1f}s behind a compaction"
        assert not worker.is_alive()
        state = EventSpool(path).compaction_state()
        assert state["pending"] and state["error"] is None and state["attempted_at"] == 0
    finally:
        d._interrupt_compaction()


def test_a_row_is_sent_only_under_the_pair_it_was_enqueued_under(
        tmp_path, dispatcher, monkeypatch):
    """Rotation and re-pointing: the current key must not carry an old key's
    rows, and an old endpoint must not receive the current key. Both kinds of
    row are KEPT and counted, then deliver once their pair is held."""
    old_key, new_key = _fake_key(), _fake_key()
    elsewhere = "http://10.20.30.40:8000/v1/logs/batch"
    path = str(tmp_path / "rotated.sqlite3")
    _write_1_17_spool(path, [
        ("evt-old-key", ENDPOINT, old_key),
        ("evt-old-endpoint", elsewhere, new_key),
    ])

    sent = []
    d = dispatcher()
    monkeypatch.setattr(d, "_post", lambda endpoint, api_key, body: (
        sent.append((endpoint, api_key, [e["event_id"] for e in body])),
        _Accepted(body))[1])
    cfg = FoxyConfig(api_key=new_key, endpoint=BASE, spool_path=path)
    d.resume(cfg)
    d._shutdown = True                  # retire resume()'s worker: this test
    d._thread.join(timeout=10)          # drives every pass itself
    assert not d._thread.is_alive()
    d._flush_spool({path})

    assert sent == []
    assert {r["event_id"] for r in _rows(path)} == {"evt-old-key", "evt-old-endpoint"}
    assert d.health({path})["awaiting_key"] == 2
    # #425 item 1 · kept, counted and said, as a notice: nothing is wrong with delivery.
    assert any("not configured with" in n for n in d.health({path})["notices"])

    spool_mod.hold_key(ENDPOINT, old_key)
    d._flush_spool({path})
    assert sent == [(ENDPOINT, old_key, ["evt-old-key"])]
    assert [r["event_id"] for r in _rows(path)] == ["evt-old-endpoint"]


# ── item 10 · one server, one fingerprint ───────────────────────────────────

@pytest.mark.parametrize("spelling", [
    "HTTP://127.0.0.1:8000/v1/logs/batch",
    "http://127.0.0.1:8000/v1/logs/batch/",
    " http://127.0.0.1:8000/v1/logs/batch",
])
def test_a_respelt_endpoint_does_not_strand_the_backlog(spelling):
    key = _fake_key()
    assert spool_mod.key_ref(spelling, key) == spool_mod.key_ref(ENDPOINT, key)


def test_default_ports_and_host_case_are_one_server():
    key = _fake_key()
    assert (spool_mod.key_ref("https://API.Example.com:443/v1/logs/batch", key)
            == spool_mod.key_ref("https://api.example.com/v1/logs/batch", key))
    assert (spool_mod.key_ref("http://LOCALHOST:80/v1/logs/batch", key)
            == spool_mod.key_ref("http://localhost/v1/logs/batch", key))
    assert (spool_mod.key_ref("https://api.example.com:8443/v1/logs/batch", key)
            != spool_mod.key_ref("https://api.example.com/v1/logs/batch", key))


def test_a_1_17_row_spelt_differently_is_delivered_by_the_same_config(
        tmp_path, dispatcher, monkeypatch):
    key = _fake_key()
    path = str(tmp_path / "respelt.sqlite3")
    _write_1_17_spool(path, [("evt-upper", "HTTP://LOCALHOST:8000/v1/logs/batch", key)])
    sent = []
    d = dispatcher()
    monkeypatch.setattr(d, "_post", lambda endpoint, api_key, body: (
        sent.append(api_key), _Accepted(body))[1])
    spool_mod.hold_key(dispatch.ingest_url("http://localhost:8000"), key)
    d._flush_spool({path})
    assert sent == [key]


# ── item 7 · the hardening cannot take the host down ────────────────────────

def test_a_hardening_failure_of_any_type_does_not_reach_the_host(tmp_path, monkeypatch):
    """The chmod this replaced could only raise OSError, which was caught. The
    ctypes path can raise ValueError (a zero-length buffer from a failed size
    probe), which was not."""
    def boom(*_args, **_kwargs):
        raise ValueError("cannot create a view of a zero-length buffer")

    monkeypatch.setattr(spool_mod, "_restrict_to_owner_windows", boom)
    monkeypatch.setattr(spool_mod.os, "chmod", boom)
    # An EMPTY cache of the real shape ({path: file id}), so the patched ctypes
    # call is actually reached. A set() here would make `.get` raise
    # AttributeError first and pass this test for the wrong reason.
    monkeypatch.setattr(spool_mod, "_secured", {})
    path = str(tmp_path / "hardening.sqlite3")
    EventSpool(path).enqueue(ENDPOINT, _fake_key(), _event("evt-still-recorded"))
    assert [r["event_id"] for r in _rows(path)] == ["evt-still-recorded"]


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows DACL")
def test_the_spool_is_owner_only_on_windows(tmp_path):
    """``chmod 0600`` does nothing here; the file must carry a protected DACL
    with one entry, full control for the user this process runs as."""
    path = str(tmp_path / "acl.sqlite3")
    EventSpool(path).enqueue(ENDPOINT, _fake_key(), _event("evt-acl"))
    out = subprocess.run(["icacls", path], capture_output=True, text=True,
                         check=True).stdout
    aces = [line.strip() for line in out.splitlines()[:-1] if line.strip()]
    aces[0] = aces[0][len(path):].strip()
    me = subprocess.run(["whoami"], capture_output=True, text=True,
                        check=True).stdout.strip().lower()
    assert len(aces) == 1, out
    assert aces[0].lower() == f"{me}:(f)", out


# ── iris-b1b B2 · the Windows owner-only cache is bounded ──────────────────

def _icacls_aces(target: str) -> tuple[list[str], str]:
    out = subprocess.run(["icacls", target], capture_output=True, text=True,
                         check=True).stdout
    aces = [line.strip() for line in out.splitlines()[:-1] if line.strip()]
    aces[0] = aces[0][len(target):].strip()
    return [ace.lower() for ace in aces], out


def _owner_cache_entries(path: str) -> list:
    """The entries ``spool._secured`` holds for one spool — the file, its
    ``-wal`` and its ``-shm`` — whatever the cache's shape: a set of
    ``(candidate, file id)`` pairs at ``d094286``, a ``{candidate: file id}``
    map after B2. Shape-agnostic on purpose, so the same test measures both."""
    return [entry for entry in spool_mod._secured
            if (entry[0] if isinstance(entry, tuple) else entry).startswith(path)]


@pytest.mark.skipif(sys.platform != "win32",
                    reason="the cache exists only for the Windows DACL; POSIX "
                           "uses chmod and caches nothing")
def test_the_owner_only_cache_is_bounded_on_windows(tmp_path, dispatcher, monkeypatch):
    """🔴 SQLite deletes and recreates ``-wal``/``-shm`` between the SDK's
    per-operation connections, every recreation has a new file id, and the
    cache kept ``(candidate, file id)`` pairs forever: a memory leak inside the
    customer's long-running process. Measured at ``d094286``: 1,303 entries for
    one spool after 600 submits. One file id per candidate path bounds it at
    three per spool, and a recreated file is still re-secured (below)."""
    path = str(tmp_path / "bounded.sqlite3")
    d = dispatcher()
    monkeypatch.setattr(d, "_post", lambda endpoint, api_key, body: _Accepted(body))
    # The delivery thread also runs `org_policy.tick()` on every loop. In the
    # full suite, earlier tests leave configs registered against closed
    # loopback ports, and each refused refresh costs ~2 s on Windows — enough
    # to starve this drain (86 rows left after 30 s, seen once). Unrelated to
    # the cache, so it is switched off here rather than waited out.
    from foxy_audit import org_policy
    monkeypatch.setattr(org_policy, "tick", lambda *_args, **_kwargs: None)
    cfg = FoxyConfig(api_key=_fake_key(), endpoint=BASE, spool_path=path)
    for n in range(250):
        d.submit(cfg, {"event_id": f"evt-{n}", "client_id": "c" * 32})
    assert d._thread is not None and d._thread.is_alive(), "no delivery thread ran"
    deadline = time.monotonic() + 60
    while _rows(path) and time.monotonic() < deadline:
        time.sleep(0.1)
    assert _rows(path) == [], "the delivery thread did not drain the spool"

    entries = _owner_cache_entries(path)
    assert len(entries) <= 3, f"{len(entries)} cache entries for one spool after 250 submits"


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows DACL")
def test_a_recreated_wal_is_still_owner_only_on_windows(tmp_path):
    """What bounding the cache must not cost: a ``-wal`` that SQLite deleted
    and created again is a new file with the directory's inherited ACL, and it
    must be secured again — the cache holds the OLD file id for that path."""
    path = str(tmp_path / "recreated.sqlite3")
    spool = EventSpool(path)
    key = _fake_key()
    me = subprocess.run(["whoami"], capture_output=True, text=True,
                        check=True).stdout.strip().lower()

    holder = sqlite3.connect(path)          # keeps -wal alive between writes
    holder.execute("SELECT COUNT(*) FROM spool_events").fetchall()
    spool.enqueue(ENDPOINT, key, _event("evt-1"))
    first = os.stat(path + "-wal").st_ino
    holder.close()                          # the last connection: SQLite deletes -wal
    assert not os.path.exists(path + "-wal")

    holder = sqlite3.connect(path)
    try:
        holder.execute("SELECT COUNT(*) FROM spool_events").fetchall()
        spool.enqueue(ENDPOINT, key, _event("evt-2"))
        assert os.stat(path + "-wal").st_ino != first, "the file id was reused; recreation unproven"
        aces, out = _icacls_aces(path + "-wal")
        assert aces == [f"{me}:(f)"], out
    finally:
        holder.close()


# ── iris-b1b B3 · the CLI counts a spool it has fully fingerprinted ────────

_LEGACY_ROWS = 4 * spool_mod.MIGRATE_BATCH     # 1,000: four library opens' worth


def _cli(capsys, *argv) -> tuple[int, str, str]:
    capsys.readouterr()
    rc = cli.main(list(argv))
    captured = capsys.readouterr()
    return rc, captured.out, captured.err


def _legacy_backlog(tmp_path, monkeypatch, key, name):
    path = str(tmp_path / name)
    _write_1_17_spool(path, [(f"evt-{n}", ENDPOINT, key) for n in range(_LEGACY_ROWS)])
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setenv("FOXY_BACKEND_URL", BASE)
    return path


def test_rekey_of_an_unfingerprinted_backlog_moves_it_all_in_one_confirm(
        tmp_path, monkeypatch, capsys):
    """🔴 The library fingerprints legacy rows 250 per open, on purpose, to keep
    the customer's thread fast — and the CLI opened once, so it counted only the
    rows done so far and every run moved the count under the operator. Measured
    at ``d094286`` on this backlog: plans of 250, 750, then 1,000 rows; six CLI
    runs before anything moved. The CLI now fingerprints everything first."""
    old_key, new_key = _fake_key(), _fake_key()
    path = _legacy_backlog(tmp_path, monkeypatch, old_key, "rekey-1000.sqlite3")
    monkeypatch.setenv("FOXY_OLD_API_KEY", old_key)

    rc, _out, err = _cli(capsys, "spool", "rekey", "--api-key", new_key, "--same-org")
    assert rc == 2
    token = _confirm_token(err)
    assert token.startswith(f"{_LEGACY_ROWS}:"), token

    rc, out, err = _cli(capsys, "spool", "rekey", "--api-key", new_key, "--same-org",
                        "--confirm", token)
    assert rc == 0, err + out
    rows = _rows(path)
    assert len(rows) == _LEGACY_ROWS
    assert {r["key_ref"] for r in rows} == {spool_mod.key_ref(ENDPOINT, new_key)}


def test_status_lists_no_unfingerprinted_group(tmp_path, monkeypatch, capsys):
    key = _fake_key()
    _legacy_backlog(tmp_path, monkeypatch, key, "status-1000.sqlite3")
    rc, out, _err = _cli(capsys, "spool", "status", "--api-key", key)
    assert rc == 0
    assert "not fingerprinted yet" not in out, out
    assert f"{_LEGACY_ROWS} row(s)" in out and "the configured key delivers these" in out, out


def test_drain_counts_every_row_of_an_unfingerprinted_backlog(tmp_path, monkeypatch,
                                                              capsys):
    key = _fake_key()
    path = _legacy_backlog(tmp_path, monkeypatch, key, "drain-1000.sqlite3")
    sent = []
    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post", staticmethod(
        lambda endpoint, api_key, body: (sent.append(len(body)), _Accepted(body))[1]))

    rc, out, _err = _cli(capsys, "spool", "drain", "--api-key", key)

    assert rc == 0, out
    assert f"delivered {_LEGACY_ROWS} of {_LEGACY_ROWS}" in out, out
    assert sum(sent) == _LEGACY_ROWS and _rows(path) == []


def test_the_rekey_call_site_passes_the_confirmed_count(tmp_path, monkeypatch, capsys):
    """THE CALL SITE, not the method. MAIN's mutation M8 changed the CLI's
    ``expected=rows`` to ``expected=None`` and escaped every test —
    ``test_rekey_recounts_inside_the_moving_transaction`` proves the method.
    Here ``pair_rows`` under-reports by one, standing in for a row that lands
    between the count and the move: the confirm run must move NOTHING."""
    old_key, new_key = _fake_key(), _fake_key()
    path = str(tmp_path / "call-site.sqlite3")
    _write_1_17_spool(path, [(f"evt-{n}", ENDPOINT, old_key) for n in range(5)])
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setenv("FOXY_BACKEND_URL", BASE)
    monkeypatch.setenv("FOXY_OLD_API_KEY", old_key)
    real_pair_rows = EventSpool.pair_rows
    monkeypatch.setattr(EventSpool, "pair_rows", lambda self, ref: real_pair_rows(self, ref) - 1)

    rc, _out, err = _cli(capsys, "spool", "rekey", "--api-key", new_key, "--same-org")
    token = _confirm_token(err)
    assert rc == 2 and token.startswith("4:"), token
    rc, out, err = _cli(capsys, "spool", "rekey", "--api-key", new_key, "--same-org",
                        "--confirm", token)

    assert rc == 2, out + err
    assert "not the 4 confirmed" in err, err
    assert {r["key_ref"] for r in _rows(path)} == {spool_mod.key_ref(ENDPOINT, old_key)}


# ── iris-b1b B4 · a busy checkpoint is not a compaction ────────────────────

#: Stated bound for a compaction a reader blocks: the checkpoint's own wait
#: (``spool.COMPACT_CHECKPOINT_WAIT_MS``) plus the VACUUM, with room to spare
#: on a loaded machine — and far under the 30 s busy timeout it replaced.
_BUSY_COMPACTION_BOUND = 10.0


def test_a_busy_checkpoint_is_not_a_compaction(tmp_path, monkeypatch, capsys):
    """🔴 ``PRAGMA wal_checkpoint(TRUNCATE)`` answers ``(busy, log,
    checkpointed)`` and the row was thrown away. With a reader holding a
    snapshot the VACUUM's pages cannot reach the main file, yet the call waited
    out the 30 s busy timeout, said ``"compacted"`` and cleared the debt — while
    the key was still in the file. Measured at ``d094286``: 33.0 s,
    ``'compacted'``, 24 key copies left. The same claim reaches ``stats()``,
    ``foxy doctor`` and rekey's "spool compacted" line."""
    key = _fake_key()
    path = str(tmp_path / "busy.sqlite3")
    _write_1_17_spool(path, [(f"evt-{n}", ENDPOINT, key) for n in range(200)])
    spool_mod.hold_key(ENDPOINT, key)
    spool = EventSpool(path)                            # blanks: debt owed
    assert spool.compaction_state()["pending"]
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)

    reader = sqlite3.connect(path)
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM spool_events").fetchone()
    try:
        started = time.monotonic()
        result = spool.compact_if_pending(force=True)
        took = time.monotonic() - started
        state = spool.compaction_state()
        assert result != "compacted", f"{result!r} after {took:.1f}s with a reader holding a snapshot"
        assert took < _BUSY_COMPACTION_BOUND, f"{took:.1f}s"
        assert state["pending"], state
        assert state["error"] and "checkpoint" in state["error"], state

        rc, out, _err = _cli(capsys, "spool", "compact")
        assert rc == 1, out
        assert "checkpoint" in out, out
    finally:
        reader.rollback()
        reader.close()

    assert spool.compact_if_pending(force=True) == "compacted"
    assert not spool.compaction_state()["pending"]
    assert key.encode() not in _spool_bytes(path)


# ── iris-b1b B5 · no VACUUM starts once flush() has signalled shutdown ─────

def test_no_vacuum_starts_after_flush_signalled_shutdown(tmp_path, dispatcher,
                                                         monkeypatch, statements):
    """🔴 THE WINDOW BEFORE THE CONNECTION IS PUBLISHED. The delivery thread
    checks ``_shutdown``, claims (which can wait out a ``BEGIN IMMEDIATE``),
    connects, and only then publishes the connection for ``flush()`` to
    interrupt. A ``flush()`` inside that window found nothing to interrupt —
    and an ``interrupt()`` sent before a statement starts is a no-op anyway —
    so the VACUUM ran after shutdown, holding the write lock the at-exit drain
    needs. Reproduced at ``d094286``: the VACUUM ran and paid the debt.

    A deterministic interleaving: the compaction thread is held just after its
    claim, ``flush()`` runs to completion, then the thread is released."""
    key = _fake_key()
    path = str(tmp_path / "window.sqlite3")
    _write_1_17_spool(path, [(f"evt-{n}", ENDPOINT, key) for n in range(200)])
    spool_mod.hold_key(ENDPOINT, key)
    EventSpool(path)
    assert EventSpool(path).compaction_state()["pending"]

    d = dispatcher()
    d._compact_not_before = float("-inf")   # iris-b1c item 2's first delay is not this test's subject
    d._paths.add(path)
    d.exit_drain_seconds = 0.5
    monkeypatch.setattr(d, "_post", lambda endpoint, api_key, body: _Accepted(body))
    held, release = threading.Event(), threading.Event()
    real_claim = EventSpool._claim_compaction

    def claim_then_hold(self, force):
        verdict = real_claim(self, force)
        held.set()
        assert release.wait(30), "never released"
        return verdict

    monkeypatch.setattr(EventSpool, "_claim_compaction", claim_then_hold)
    worker = threading.Thread(target=d._compact, daemon=True)
    worker.start()
    assert held.wait(30), "the compaction never reached its claim"

    d.flush()                                  # completes while the thread is held
    statements.clear()
    release.set()
    worker.join(timeout=30)

    assert not worker.is_alive()
    assert _vacuums(statements) == 0, "a VACUUM was issued after shutdown was signalled"
    state = EventSpool(path).compaction_state()
    assert state["pending"] and state["error"] is None and state["attempted_at"] == 0



def test_a_shutdown_just_after_the_last_check_still_stops_the_vacuum(
        tmp_path, dispatcher, monkeypatch):
    """The other half of the window, where ``interrupt()`` cannot help: the
    compaction asks "stop?" one last time, the answer is still no, and
    ``flush()`` lands before the VACUUM's first instruction — its interrupt
    reaches a connection with no statement running, which SQLite ignores.
    Only the progress handler, asking the same question throughout the VACUUM,
    stops it. Here the first answer is held back until ``flush()`` has run."""
    key = _fake_key()
    path = str(tmp_path / "handler.sqlite3")
    _write_1_17_spool(path, [(f"evt-{n}", ENDPOINT, key) for n in range(200)])
    spool_mod.hold_key(ENDPOINT, key)
    EventSpool(path)

    d = dispatcher()
    d._compact_not_before = float("-inf")   # iris-b1c item 2's first delay is not this test's subject
    d._paths.add(path)
    d.exit_drain_seconds = 0.5
    monkeypatch.setattr(d, "_post", lambda endpoint, api_key, body: _Accepted(body))
    asked, flushed = threading.Event(), threading.Event()
    real_should_stop = d._compaction_should_stop

    def should_stop():
        if not asked.is_set():                 # the last check before the VACUUM
            asked.set()
            assert flushed.wait(30), "flush never ran"
            return False                       # ...answered before flush() landed
        return real_should_stop()

    d._compaction_should_stop = should_stop
    worker = threading.Thread(target=d._compact, daemon=True)
    worker.start()
    assert asked.wait(30), "the compaction never asked"
    d.flush()                                  # interrupt() finds no running statement
    flushed.set()
    worker.join(timeout=30)

    assert not worker.is_alive()
    state = EventSpool(path).compaction_state()
    assert state["pending"] and state["attempted_at"] == 0, state



# ── iris-b1b B6 · a compaction check that owes nothing takes no write lock ──

def _answer_under_a_held_write_lock(path: str, spool: EventSpool) -> tuple[bool, object]:
    """Run ``compact_if_pending()`` while another connection holds ``BEGIN
    IMMEDIATE``: (did it answer within 2 s, what it answered). A thread and a
    bounded join, so the failing case costs 2 s rather than the 30 s busy
    timeout; the lock is released afterwards either way."""
    locker = sqlite3.connect(path, timeout=0)
    locker.execute("BEGIN IMMEDIATE")
    answer = {}
    worker = threading.Thread(target=lambda: answer.setdefault("r", spool.compact_if_pending()),
                              daemon=True)
    try:
        worker.start()
        worker.join(timeout=2)
        answered = not worker.is_alive()
    finally:
        locker.rollback()
        locker.close()
        worker.join(timeout=40)
    return answered, answer.get("r")


def test_a_clean_compaction_check_takes_no_write_lock(tmp_path):
    """🔴 ``_claim_compaction`` opened with ``BEGIN IMMEDIATE`` on every check,
    clean or not, and the delivery thread checks every path once a minute —
    ``due()`` avoids write locks on an idle spool on purpose, and this put one
    back. Reproduced at ``d094286``: a clean spool's check blocked until the
    other connection let go. It reads first now, and locks only to claim."""
    path = str(tmp_path / "clean.sqlite3")
    spool = EventSpool(path)
    assert not spool.compaction_state()["pending"]
    answered, result = _answer_under_a_held_write_lock(path, spool)
    assert answered, "a clean spool's compaction check waited on another connection's lock"
    assert result == "clean"


def test_a_deferred_compaction_check_takes_no_write_lock(tmp_path):
    """The other answer that needs no lock: a debt that is owed but was
    attempted within ``COMPACT_RETRY_SECONDS`` — the delivery thread's usual
    answer for the hour after a failed or busy attempt."""
    key = _fake_key()
    path = str(tmp_path / "deferred.sqlite3")
    _write_1_17_spool(path, [("evt-0", ENDPOINT, key)])
    spool_mod.hold_key(ENDPOINT, key)
    spool = EventSpool(path)
    spool._set_meta(compaction_attempted_at=time.time())
    assert spool.compaction_state()["pending"]
    answered, result = _answer_under_a_held_write_lock(path, spool)
    assert answered, "a rate-limited compaction check waited on another connection's lock"
    assert result == "deferred"



# ── iris-b1b rework G3 · one predicate, and a public fingerprinting step ────

def test_fingerprint_all_fingerprints_every_row_and_blanks_none(tmp_path):
    """The operator's step, in the spool where the predicate lives: every
    legacy row gets its ``key_ref``, and NONE loses its key — not even with the
    key held in this process, which is exactly when the per-open migration
    would blank. It ends when a batch fingerprints nothing."""
    key = _fake_key()
    path = str(tmp_path / "fingerprint-all.sqlite3")
    _write_1_17_spool(path, [(f"evt-{n}", ENDPOINT, key) for n in range(_LEGACY_ROWS)])
    spool = EventSpool(path)                  # key not held: the open blanks nothing
    spool_mod.hold_key(ENDPOINT, key)         # held now — a blanking step would blank

    assert spool.fingerprint_all() == _LEGACY_ROWS - spool_mod.MIGRATE_BATCH
    rows = _rows(path)
    assert {r["key_ref"] for r in rows} == {spool_mod.key_ref(ENDPOINT, key)}
    assert all(r["api_key"] == key for r in rows), "fingerprint_all blanked a key"
    assert spool.compaction_state()["generation"] == 1  # U1's upgrade debt alone: nothing blanked
    assert spool.fingerprint_all() == 0


def _string_literals(source: str) -> list[str]:
    """Every string literal in ``source`` as the compiler sees it: adjacent
    literals already joined, f-string pieces included, whitespace collapsed —
    so a predicate split across lines is still one predicate."""
    import ast
    import re
    found = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            found.append(node.value)
        elif isinstance(node, ast.JoinedStr):
            found.append("".join(part.value for part in node.values
                                 if isinstance(part, ast.Constant)))
    return [re.sub(r"\s+", " ", text) for text in found]


def test_the_unfingerprinted_predicate_is_written_once():
    """🔴 Three copies of ``api_key != '' AND key_ref = ''`` — ``stats()``, the
    per-open migration and the CLI's loop — were one drift away from a loop that
    stops early (B3's moving count, back) or never stops. One definition."""
    import pathlib
    package = pathlib.Path(spool_mod.__file__).parent
    predicate = "api_key != '' AND key_ref = ''"

    def copies(name: str) -> int:
        source = (package / name).read_text(encoding="utf-8")
        return sum(text.count(predicate) for text in _string_literals(source))

    assert copies("spool.py") == 1, "the predicate is spelled out more than once in spool.py"
    assert copies("cli.py") == 0, "the CLI carries its own copy of the predicate"


def test_the_cli_calls_no_private_spool_method():
    """The CLI reached into ``sp._connection()`` and ``sp._migrate_keys()``.
    It uses the spool's public surface now; the private helpers can change
    under it without the CLI silently drifting."""
    import ast
    import pathlib
    private = {name for name in vars(EventSpool)
               if name.startswith("_") and not name.startswith("__")}
    source = (pathlib.Path(spool_mod.__file__).parent / "cli.py").read_text(encoding="utf-8")
    used = sorted({node.attr for node in ast.walk(ast.parse(source))
                   if isinstance(node, ast.Attribute) and node.attr in private})
    assert used == [], f"cli.py uses private EventSpool methods: {used}"



# ── iris-b1b rework G1 · a "look" command blanks no key ─────────────────────

def _plaintext(path: str) -> int:
    return sum(1 for row in _rows(path) if row["api_key"])


def test_status_leaves_every_key_in_place(tmp_path, monkeypatch, capsys):
    """🔴 ``status`` held the configured key BEFORE it opened the spool, so the
    open's migration — and then the fingerprinting loop — blanked every row
    under that key: 1,000 → 0 at ``bd965dd``, and a compaction owed. ``status``
    delivers nothing, so that broke the rule the migration is built on — a row
    is blanked only by a process that can deliver it — and a 1.17 process still
    sharing the spool would then send every one of those rows with an empty
    bearer (B7's scenario, spool-wide, set off by looking)."""
    key = _fake_key()
    path = _legacy_backlog(tmp_path, monkeypatch, key, "status-keeps-keys.sqlite3")

    rc, out, _err = _cli(capsys, "spool", "status", "--api-key", key)

    assert rc == 0
    assert _plaintext(path) == _LEGACY_ROWS, f"{_plaintext(path)} of {_LEGACY_ROWS} rows kept their key"
    assert EventSpool(path).compaction_state()["generation"] == 1  # U1's upgrade debt alone: nothing blanked
    assert f"{_LEGACY_ROWS} row(s)" in out and "the configured key delivers these" in out, out


def test_a_rekey_plan_run_leaves_every_key_in_place(tmp_path, monkeypatch, capsys):
    """The same rule for ``rekey``'s first run, which only prints a plan. The
    spool holds rows under the configured key too — the rows a held key would
    blank — and under the old key being moved."""
    old_key, new_key = _fake_key(), _fake_key()
    path = str(tmp_path / "plan-keeps-keys.sqlite3")
    _write_1_17_spool(path, [(f"evt-new-{n}", ENDPOINT, new_key) for n in range(_LEGACY_ROWS)]
                      + [(f"evt-old-{n}", ENDPOINT, old_key) for n in range(5)])
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setenv("FOXY_BACKEND_URL", BASE)
    monkeypatch.setenv("FOXY_OLD_API_KEY", old_key)

    rc, _out, err = _cli(capsys, "spool", "rekey", "--api-key", new_key, "--same-org")

    assert rc == 2 and _confirm_token(err).startswith("5:"), err
    assert _plaintext(path) == _LEGACY_ROWS + 5
    assert EventSpool(path).compaction_state()["generation"] == 1  # U1's upgrade debt alone: nothing blanked



# ── iris-b1b rework G2 · a refused command writes nothing ───────────────────

@pytest.mark.parametrize("command", ["drain", "rekey"])
@pytest.mark.parametrize("why", ["no key", "refused transport"])
def test_a_refused_drain_or_rekey_writes_nothing(command, why, tmp_path, monkeypatch,
                                                 capsys):
    """🔴 The fingerprinting ran before the checks for a missing key and a
    refused transport, so a command about to exit 2 had already rewritten the
    spool — and merely OPENING it writes (WAL mode, the added columns, the
    per-open migration). It refuses before it opens now: the file is
    byte-for-byte what it was, and no ``-wal``/``-shm`` appeared."""
    path = str(tmp_path / "refused.sqlite3")
    _write_1_17_spool(path, [(f"evt-{n}", ENDPOINT, _fake_key()) for n in range(20)])
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.delenv("FOXY_API_KEY", raising=False)
    monkeypatch.setenv("FOXY_OLD_API_KEY", _fake_key())
    argv = ["spool", command]
    if why == "no key":
        monkeypatch.setenv("FOXY_BACKEND_URL", BASE)
    else:
        monkeypatch.setenv("FOXY_BACKEND_URL", "http://staging.internal:8000")
        argv += ["--api-key", _fake_key()]
    if command == "rekey":
        argv += ["--same-org"]
    before = hashlib.sha256(open(path, "rb").read()).hexdigest()

    rc, out, err = _cli(capsys, *argv)

    assert rc == 2, out + err
    assert hashlib.sha256(open(path, "rb").read()).hexdigest() == before, \
        f"a refused `{command}` ({why}) wrote to the spool"
    assert not os.path.exists(path + "-wal") and not os.path.exists(path + "-shm")



# ── iris-b1b rework G4 · a busy checkpoint's reason says what is true ───────

class _ReaderAfterTheVacuum:
    """A connection that opens a reader just AFTER the VACUUM — at the
    checkpoint's own busy-timeout pragma — so the checkpoint can copy every
    frame into the main file but cannot reset the WAL: the ``(1, N, N)`` case."""

    def __init__(self, conn, path, readers):
        self._conn, self._path, self._readers = conn, path, readers

    def execute(self, sql, *args):
        if sql.startswith("PRAGMA busy_timeout ="):
            reader = sqlite3.connect(self._path)
            reader.execute("BEGIN")
            reader.execute("SELECT COUNT(*) FROM spool_events").fetchone()
            self._readers.append(reader)
        return self._conn.execute(sql, *args)

    def __enter__(self):
        self._conn.__enter__()
        return self

    def __exit__(self, *exc):
        return self._conn.__exit__(*exc)

    def __getattr__(self, name):
        return getattr(self._conn, name)


def _debt_under(tmp_path, name, rows=200):
    key = _fake_key()
    path = str(tmp_path / name)
    _write_1_17_spool(path, [(f"evt-{n}", ENDPOINT, key) for n in range(rows)])
    spool_mod.hold_key(ENDPOINT, key)
    spool = EventSpool(path)                            # blanks: a compaction owed
    assert spool.compaction_state()["pending"]
    return key, path, spool


def test_a_checkpoint_that_copied_everything_does_not_say_otherwise(tmp_path, monkeypatch):
    """🔴 With a reader opened after the VACUUM the checkpoint answered
    ``(1, 17, 17)``: every page had reached the main file — which held no key —
    and only the WAL could not be reset. "busy" and still owed is right (the WAL
    may hold old pages); the recorded reason, "…not yet the one on disk", was
    not. Reproduced at ``bd965dd`` with 28 of 28 frames."""
    key, path, spool = _debt_under(tmp_path, "copied-everything.sqlite3")
    readers = []
    real_connect = EventSpool._connect
    monkeypatch.setattr(EventSpool, "_connect",
                        lambda self: _ReaderAfterTheVacuum(real_connect(self), path, readers))
    try:
        result = spool.compact_if_pending(force=True)
        # Read WHILE the reader still holds its snapshot: once it lets go, the
        # next connection to close is the last one and SQLite checkpoints on
        # close, which would clean the main file whatever had happened here.
        main_file = open(path, "rb").read()
    finally:
        for reader in readers:
            reader.rollback()
            reader.close()
        monkeypatch.undo()

    state = spool.compaction_state()
    assert readers, "the reader was never opened after the VACUUM"
    assert result == "busy" and state["pending"], (result, state)
    reason = state["error"]
    assert "not yet the one on disk" not in reason, reason
    assert "WAL" in reason and "reset" in reason, reason
    assert key.encode() not in main_file, "the reason's 'main file rebuilt' is false"


def test_a_checkpoint_that_left_pages_behind_says_so(tmp_path):
    """The other case must keep saying it: a reader holding a snapshot from
    BEFORE the VACUUM keeps the rebuilt pages out of the main file, which still
    holds the old key bytes. #473 · unless SQLite zeroed them as it freed them
    (secure_delete on): then no key byte is in the main file at all."""
    key, path, spool = _debt_under(tmp_path, "pages-behind.sqlite3")
    reader = sqlite3.connect(path)
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM spool_events").fetchone()
    try:
        assert spool.compact_if_pending(force=True) == "busy"
        # While the reader holds: once it leaves, a checkpoint-on-close copies
        # the rebuilt pages in and this state is gone (see the test above).
        main_file = open(path, "rb").read()
    finally:
        reader.rollback()
        reader.close()
    reason = spool.compaction_state()["error"]
    assert "not yet the one on disk" in reason, reason
    if _secure_delete_on():
        assert key.encode() not in main_file, "secure_delete is on, yet the main file holds the key"
    else:
        assert key.encode() in main_file, "the case this pins did not arise"



# ── iris-b1b rework G5 · compact's advice fits its outcome ──────────────────

_CONTENTION_ADVICE = "Close whatever else has the spool open"


def test_compact_gives_the_contention_advice_only_for_busy(tmp_path, monkeypatch, capsys):
    """"Close whatever else has the spool open" was printed for EVERY
    non-success — a ``disk I/O error``, a ``malformed`` file — where it is no
    help at all. ``failed`` prints its recorded error; ``busy`` alone gets the
    advice about another connection."""
    _key, failing, _spool = _debt_under(tmp_path, "compact-failed.sqlite3", rows=50)
    monkeypatch.setenv("FOXY_SPOOL_PATH", failing)
    real_connect = EventSpool._connect
    monkeypatch.setattr(EventSpool, "_connect", lambda self: _VacuumFails(real_connect(self)))
    rc, out, _err = _cli(capsys, "spool", "compact")
    monkeypatch.setattr(EventSpool, "_connect", real_connect)
    assert rc == 1 and "compaction: failed" in out, out
    assert "DatabaseError" in out, out
    assert _CONTENTION_ADVICE not in out, out

    _key, busy, _spool = _debt_under(tmp_path, "compact-busy.sqlite3", rows=50)
    monkeypatch.setenv("FOXY_SPOOL_PATH", busy)
    reader = sqlite3.connect(busy)
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM spool_events").fetchone()
    try:
        rc, out, _err = _cli(capsys, "spool", "compact")
    finally:
        reader.rollback()
        reader.close()
    assert rc == 1 and "compaction: busy" in out, out
    assert _CONTENTION_ADVICE in out, out



# ── iris-b1b rework G8 · an unchanged file is secured once ──────────────────

@pytest.mark.skipif(sys.platform != "win32",
                    reason="the Windows DACL; POSIX uses chmod and caches nothing")
def test_an_unchanged_spool_is_secured_once_on_windows(tmp_path, monkeypatch):
    """MAIN's probe N2a turned ``if _secured.get(candidate) == file_id:`` into
    ``if False:`` — the cache stayed bounded, but the DACL was rewritten on
    EVERY connect, often on the customer's thread — and every test stayed
    green. The docstring promises an unchanged file is secured once; this holds
    it to that. (The -wal/-shm are recreated between connections, so they are
    secured again by design — only the main file is counted.)"""
    path = str(tmp_path / "secured-once.sqlite3")
    secured = []
    real_restrict = spool_mod._restrict_to_owner_windows

    def counting(candidate):
        secured.append(candidate)
        return real_restrict(candidate)

    monkeypatch.setattr(spool_mod, "_restrict_to_owner_windows", counting)
    key = _fake_key()
    for n in range(5):
        EventSpool(path).enqueue(ENDPOINT, key, _event(f"evt-{n}"))

    assert secured.count(path) == 1, \
        f"the unchanged spool file was secured {secured.count(path)} times"



# ── iris-b1b rework 2 · C4 · one broken path costs the others nothing ───────

def test_a_broken_spool_path_does_not_stop_the_others_compacting(tmp_path, dispatcher):
    """🔴 ``_compact`` walked every path with no isolation, so a path that
    raised — here a directory where a spool should be — ended the loop, and a
    path after it that owed a compaction was skipped on every check for as long
    as the first kept failing. Reproduced at ``7fde74b``: ``OperationalError``
    out of ``_compact`` and the second path still owing. ``_flush_spool``
    already isolates each path; so does this now."""
    broken = tmp_path / "a-directory-not-a-spool"
    broken.mkdir()
    _key, owes, _spool = _debt_under(tmp_path, "owes.sqlite3", rows=20)
    d = dispatcher()
    d._compact_not_before = float("-inf")   # iris-b1c item 2's first delay is not this test's subject
    d._paths = [str(broken), owes]           # a list: the broken path FIRST, deterministically

    d._compact()

    assert not EventSpool(owes).compaction_state()["pending"], "the second path was skipped"
    # Recorded under its own name since rework 3 · W5, not as a delivery error.
    assert "OperationalError" in d._compaction_errors[str(broken)], d._compaction_errors



# ── iris-b1b rework 2 · C1 · `foxy doctor` blanks no key ────────────────────

class _DoctorResponse:
    """What doctor's direct POST and two GETs get back — they never touch the spool."""

    status_code = 202
    ok = True
    text = ""
    headers: dict = {}

    def __init__(self, payload=None):
        self._payload = payload or {"status": "accepted"}

    def json(self):
        return self._payload

    def raise_for_status(self):
        return None


def test_doctor_blanks_no_key_and_counts_the_configured_rows(tmp_path, monkeypatch, capsys):
    """🔴 The G1 defect in the other readout: ``dispatch.health(cfg)`` HELD the
    configured key and then opened the spool, so the open's migration blanked a
    batch — 1,000 → 750 keys at ``7fde74b``, a compaction owed, and doctor then
    reported that debt as a red line of its own making. ``doctor`` delivers
    nothing through the spool (its test log is a direct POST), so it must not
    blank; it answers "is this the configured key's row" by fingerprint."""
    key = _fake_key()
    path = _legacy_backlog(tmp_path, monkeypatch, key, "doctor-keeps-keys.sqlite3")
    monkeypatch.setattr(cli.requests, "post", lambda *a, **k: _Accepted(k.get("json")))
    monkeypatch.setattr(cli.requests, "get",
                        lambda *a, **k: _DoctorResponse({"ok": True, "count": 0}))
    monkeypatch.setattr(cli.udp, "send_ping", lambda *a, **k: True)

    _rc, out, _err = _cli(capsys, "doctor", "--api-key", key)

    assert _plaintext(path) == _LEGACY_ROWS, f"{_plaintext(path)} of {_LEGACY_ROWS} rows kept their key"
    assert EventSpool(path).compaction_state()["generation"] == 1  # U1's upgrade debt alone: nothing blanked
    assert f"{_LEGACY_ROWS} event(s) pending" in out, out
    assert "not configured with" not in out, "doctor counted the configured key's rows as awaiting a key"

    readout = dispatch.health(FoxyConfig.resolve(api_key=key))
    assert readout["awaiting_key"] == 0, readout
    assert _plaintext(path) == _LEGACY_ROWS



# ── iris-b1b rework 2 · C6 · drain compacts before it exits ─────────────────

def _drainable(tmp_path, monkeypatch, name, rows=40):
    key = _fake_key()
    path = str(tmp_path / name)
    _write_1_17_spool(path, [(f"evt-{n}", ENDPOINT, key) for n in range(rows)])
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setenv("FOXY_BACKEND_URL", BASE)
    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post",
                        staticmethod(lambda endpoint, api_key, body: _Accepted(body)))
    return key, path


def test_drain_compacts_before_it_exits(tmp_path, monkeypatch, capsys):
    """🔴 The dispatcher ``drain`` delivers with blanks keys as it goes, and the
    command then exited — a process about to exit, with nothing left to pay the
    compaction it had just made owed. Reproduced at ``7fde74b``: a 40-row drain
    exited 0 with a compaction owed and the key still in the file. ``rekey``
    already compacted before exit for exactly this reason."""
    key, path = _drainable(tmp_path, monkeypatch, "drain-compacts.sqlite3")
    assert key.encode() in _spool_bytes(path)

    rc, out, _err = _cli(capsys, "spool", "drain", "--api-key", key)

    assert rc == 0, out
    assert _rows(path) == []
    assert not EventSpool(path).compaction_state()["pending"]
    assert key.encode() not in _spool_bytes(path), "the drained key is still in the file"


def test_a_drain_that_cannot_compact_says_so_and_exits_1(tmp_path, monkeypatch, capsys):
    """The same contract as ``rekey``: if the compaction cannot finish — here a
    reader holds the spool — say so, name ``foxy spool compact``, exit 1."""
    key, path = _drainable(tmp_path, monkeypatch, "drain-busy.sqlite3")
    # Open it once first: a 1.17 file is still in rollback-journal mode, where a
    # reader's lock would block the switch to WAL itself — a different failure.
    EventSpool(path)
    reader = sqlite3.connect(path)
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM spool_events").fetchone()
    try:
        rc, out, _err = _cli(capsys, "spool", "drain", "--api-key", key)
    finally:
        reader.rollback()
        reader.close()
    assert rc == 1, out
    assert "foxy spool compact" in out, out



# ── iris-b1b rework 2 · C8 · rekey never leaves the live key over its cap ────

def _rekey_backlog(tmp_path, monkeypatch, name, old_rows, live_rows, cap):
    old_key, new_key = _fake_key(), _fake_key()
    path = str(tmp_path / name)
    _write_1_17_spool(path, [(f"evt-old-{n}", ENDPOINT, old_key) for n in range(old_rows)]
                      + [(f"evt-live-{n}", ENDPOINT, new_key) for n in range(live_rows)])
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setenv("FOXY_BACKEND_URL", BASE)
    monkeypatch.setenv("FOXY_OLD_API_KEY", old_key)
    monkeypatch.setenv("FOXY_SPOOL_MAX_ROWS", str(cap))
    return old_key, new_key, path


def test_rekey_refuses_a_move_that_would_put_the_live_key_over_its_cap(
        tmp_path, monkeypatch, capsys):
    """🔴 Reproduced at ``7fde74b``: the live pair held 1 row against a cap of 4
    and 4 rows sat under the old key; the plan never mentioned the cap, the
    confirm moved them, the live pair held 5 against 4 — and the next live
    event was refused (``SpoolFull``, ``scope="pair"``). At the 100 000-row cap
    that is hours of refused evidence while the moved backlog drains. The plan
    now states the result against the cap, and a move that does not fit moves
    nothing and names both ways out."""
    old_key, new_key, path = _rekey_backlog(tmp_path, monkeypatch, "over-cap.sqlite3",
                                            old_rows=4, live_rows=1, cap=4)
    old_ref = spool_mod.key_ref(ENDPOINT, old_key)
    new_ref = spool_mod.key_ref(ENDPOINT, new_key)

    rc, _out, err = _cli(capsys, "spool", "rekey", "--api-key", new_key, "--same-org")
    assert rc == 2
    assert "cap of 4" in err and "5" in err, err
    assert "foxy spool drain" in err and "FOXY_SPOOL_MAX_ROWS" in err, err

    token = f"4:{old_ref[:12]}:{new_ref[:12]}"      # what an earlier, fitting plan would have printed
    rc, _out, err = _cli(capsys, "spool", "rekey", "--api-key", new_key, "--same-org",
                         "--confirm", token)
    assert rc == 2, err
    assert sorted(r["key_ref"] for r in _rows(path)) == sorted([old_ref] * 4 + [new_ref])
    EventSpool(path, max_rows=4).enqueue(ENDPOINT, new_key, _event("evt-next-live"))


def test_the_move_rechecks_the_cap_inside_its_own_transaction(tmp_path):
    """Live traffic can fill the gap between the plan and the confirm: one more
    live event arrives after the plan, and 2 live + 3 moved = 5 is over the cap
    of 4. The re-check under the move's own write lock refuses, and nothing
    moves. (Since rework 4 · F1 the plan itself refuses 1 live + 3 = 4 — at the
    cap is full — so this drives ``EventSpool.rekey`` directly and exercises the
    5; iris-b1c item 20 corrected a docstring that still called the 4 a fit.)"""
    old_key, new_key = _fake_key(), _fake_key()
    path = str(tmp_path / "recheck-cap.sqlite3")
    _write_1_17_spool(path, [(f"evt-old-{n}", ENDPOINT, old_key) for n in range(3)]
                      + [("evt-live-0", ENDPOINT, new_key)])
    spool = EventSpool(path, max_rows=4)
    spool.fingerprint_all()
    old_ref = spool_mod.key_ref(ENDPOINT, old_key)
    spool.enqueue(ENDPOINT, new_key, _event("evt-live-late"))   # live traffic, after the plan

    with pytest.raises(ValueError, match="cap of 4"):
        spool.rekey(old_ref, ENDPOINT, new_key, expected=3)
    assert spool.pair_rows(old_ref) == 3


def test_a_cap_of_zero_still_means_no_cap_for_rekey(tmp_path, monkeypatch, capsys):
    old_key, new_key, path = _rekey_backlog(tmp_path, monkeypatch, "no-cap.sqlite3",
                                            old_rows=4, live_rows=1, cap=0)
    rc, _out, err = _cli(capsys, "spool", "rekey", "--api-key", new_key, "--same-org")
    assert rc == 2
    rc, out, err = _cli(capsys, "spool", "rekey", "--api-key", new_key, "--same-org",
                        "--confirm", _confirm_token(err))
    assert rc == 0, out + err
    assert {r["key_ref"] for r in _rows(path)} == {spool_mod.key_ref(ENDPOINT, new_key)}



# ── iris-b1b rework 2 · C2 · the DACL never locks out the file's owner ──────

_A_FOREIGN_OWNER = "S-1-5-21-1111111111-2222222222-3333333333-1001"


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows DACL")
@pytest.mark.parametrize("owner", [_A_FOREIGN_OWNER, OSError(5, "Access is denied")],
                         ids=["owned-by-someone-else", "owner-unreadable"])
def test_a_file_this_user_does_not_own_keeps_its_access_on_windows(owner, tmp_path,
                                                                    monkeypatch):
    """🔴 The DACL written granted the user RUNNING this process, not the
    file's owner — so an admin running ``foxy doctor`` or ``foxy spool …`` on a
    service's spool in a shared directory would rewrite it to itself alone, and
    the service would fail to open its own spool and have its events refused.
    POSIX never does this: a non-owner's ``chmod`` fails. Confirmed by reading
    at ``7fde74b``; reproducing it for real needs a second account, so the
    owner-reading seam stands in front of the check. A process that does not
    own the file — or cannot read who does — leaves its access untouched."""
    path = str(tmp_path / "not-mine.sqlite3")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("x")
    before, _out = _icacls_aces(path)

    def read_owner(_path):
        if isinstance(owner, OSError):
            raise owner
        return owner

    monkeypatch.setattr(spool_mod, "_file_owner_sid_windows", read_owner, raising=False)
    monkeypatch.setattr(spool_mod, "_secured", {})

    spool_mod._restrict_to_owner(path)

    after, out = _icacls_aces(path)
    assert after == before, f"the DACL of a file this user does not own was rewritten:\n{out}"


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows DACL")
def test_the_dacl_written_names_the_files_owner_on_windows(tmp_path, monkeypatch):
    """The other half: a spool this process creates — owned by its user — still
    ends owner-only, and the one entry is the file's OWNER, read independently
    of the SDK (PowerShell ``Get-Acl``)."""
    path = str(tmp_path / "mine.sqlite3")
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("x")
    monkeypatch.setattr(spool_mod, "_secured", {})
    spool_mod._restrict_to_owner(path)

    aces, out = _icacls_aces(path)
    owner = subprocess.run(
        ["powershell", "-NoProfile", "-Command", f"(Get-Acl -LiteralPath '{path}').Owner"],
        capture_output=True, text=True, check=True).stdout.strip().lower()
    assert aces == [f"{owner}:(f)"], (owner, out)



# ── iris-b1b rework 3 · W7 · no operator output shows an endpoint's userinfo ─

def _secret() -> str:
    return f"TESTONLY-{uuid.uuid4().hex[:12]}"


def test_no_spool_command_prints_an_endpoints_userinfo(tmp_path, monkeypatch, capsys):
    """🔴 A row whose endpoint is ``https://svc:<secret>@gateway…/v1/logs/batch``
    had the secret printed by ``foxy spool status`` (plain and ``--json``), the
    rekey plan and drain's summary — all four, at ``a610c7a``. ``_refusal`` and
    ``redirect_refusal`` show scheme and host only for this very reason. Each
    output must still SHOW the endpoint; only its userinfo goes."""
    secret = _secret()
    base = f"https://svc:{secret}@gateway.example"
    live, old = _fake_key(), _fake_key()
    path = str(tmp_path / "userinfo.sqlite3")
    spool = EventSpool(path)
    for n in range(2):
        spool.enqueue(dispatch.ingest_url(base), old, _event(f"evt-userinfo-{n}"))
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setenv("FOXY_BACKEND_URL", base)
    monkeypatch.setenv("FOXY_OLD_API_KEY", old)
    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post",
                        staticmethod(lambda endpoint, api_key, body: _Accepted(body)))

    outputs = {                                  # in this order: drain empties the spool
        "status": _cli(capsys, "spool", "status", "--api-key", live),
        "status --json": _cli(capsys, "spool", "status", "--json", "--api-key", live),
        "the rekey plan": _cli(capsys, "spool", "rekey", "--api-key", live, "--same-org"),
        "drain's summary": _cli(capsys, "spool", "drain", "--api-key", old, "--seconds", "5"),
    }

    for name, (_rc, out, err) in outputs.items():
        assert secret not in out + err, f"{name} printed the secret:\n{out}{err}"
        assert "gateway.example" in out + err, f"{name} shows no endpoint at all:\n{out}{err}"
    groups = json.loads(outputs["status --json"][1])["groups"]
    assert [g["endpoint"] for g in groups] == ["https://****@gateway.example/v1/logs/batch"]


class _Redirected(_DoctorResponse):
    status_code = 307
    headers = {"Location": "/v1/logs/batch/"}


@pytest.mark.parametrize("backend", ["accepts", "unreachable", "redirects"])
def test_doctor_shows_the_backend_without_its_userinfo(backend, tmp_path, monkeypatch,
                                                      capsys):
    """W7 · every operator output — and ``foxy doctor`` names the backend on
    three lines: its header, an unreachable backend, a redirecting one."""
    secret = _secret()
    monkeypatch.setenv("FOXY_SPOOL_PATH", str(tmp_path / "doctor-userinfo.sqlite3"))

    def post(*_args, **_kwargs):
        if backend == "unreachable":
            raise cli.requests.ConnectionError("connection refused")
        return _Redirected() if backend == "redirects" else _Accepted(_kwargs.get("json"))

    monkeypatch.setattr(cli.requests, "post", post)
    monkeypatch.setattr(cli.requests, "get",
                        lambda *a, **k: _DoctorResponse({"ok": True, "count": 0}))
    monkeypatch.setattr(cli.udp, "send_ping", lambda *a, **k: True)

    _rc, out, err = _cli(capsys, "doctor", "--api-key", _fake_key(),
                         "--backend", f"https://svc:{secret}@gateway.example")

    assert secret not in out + err, out + err
    assert "backend : https://****@gateway.example" in out, out
    if backend == "unreachable":
        assert "Backend unreachable at https://****@gateway.example " in out, out
    if backend == "redirects":
        assert "Backend at https://****@gateway.example: " in out, out



# ── iris-b1b rework 3 · W5 · a compaction failure is not a delivery error ────

def test_a_compaction_failure_is_a_compaction_problem_not_a_delivery_error(tmp_path,
                                                                          dispatcher):
    """🔴 C4 recorded a compaction failure in ``_last_error``, which ``health()``
    and ``foxy doctor`` print as the LAST DELIVERY ERROR: it read as a delivery
    failure, and it overwrote a real one — at ``a610c7a`` a ``ConnectionError``
    gave way to ``OperationalError: unable to open database file``. Now the
    delivery error stays where it was, the compaction failure is a compaction
    problem of its own, and it clears once that path compacts."""
    broken = tmp_path / "a-directory-not-a-spool"
    broken.mkdir()
    d = dispatcher()
    d._compact_not_before = float("-inf")   # iris-b1c item 2's first delay is not this test's subject
    delivery = "ConnectionError: the backend refused the connection"
    d._delivery_errors[str(broken)] = delivery
    d._paths = [str(broken)]

    d._compact()
    readout = d.health({str(broken)})

    assert d._delivery_errors[str(broken)] == delivery and readout["last_error"] == delivery
    assert "OperationalError" in readout["compaction_errors"][str(broken)], readout
    assert any("could not be compacted" in p and "OperationalError" in p
               for p in readout["problems"]), readout["problems"]

    broken.rmdir()
    EventSpool(str(broken))                  # a real spool at that path now
    d._next_compact_check = 0
    d._compact()
    assert d.health({str(broken)})["compaction_errors"] == {}



# ── iris-b1b rework 4 · F1 · a move may not fill the live key's cap exactly ──

def test_rekey_refuses_a_move_that_would_fill_the_live_key_to_its_cap(tmp_path,
                                                                      monkeypatch, capsys):
    """🔴 ``enqueue`` refuses at ``rows >= max_rows``, so a pair AT its cap is
    already full — and C8 refused only ``live + moved > cap``. Reproduced at
    ``d516012``: cap 4, live 0, 4 under the old key — the plan issued a token,
    the confirm moved all 4, the live pair sat at 4/4, and the application's
    next event was refused (``SpoolFull``, scope "pair"). At the exact boundary
    no token is issued, a confirm moves nothing, and the next event fits."""
    old_key, new_key, path = _rekey_backlog(tmp_path, monkeypatch, "fills-cap.sqlite3",
                                            old_rows=4, live_rows=0, cap=4)
    old_ref = spool_mod.key_ref(ENDPOINT, old_key)
    new_ref = spool_mod.key_ref(ENDPOINT, new_key)

    rc, _out, err = _cli(capsys, "spool", "rekey", "--api-key", new_key, "--same-org")
    assert rc == 2
    assert "cap of 4" in err and "foxy spool drain" in err and "FOXY_SPOOL_MAX_ROWS" in err, err
    assert "--confirm" not in err, f"a token was issued for a move that fills the cap:\n{err}"

    token = f"4:{old_ref[:12]}:{new_ref[:12]}"     # what d516012's plan printed
    rc, _out, err = _cli(capsys, "spool", "rekey", "--api-key", new_key, "--same-org",
                         "--confirm", token)
    assert rc == 2, err
    assert [r["key_ref"] for r in _rows(path)] == [old_ref] * 4
    EventSpool(path, max_rows=4).enqueue(ENDPOINT, new_key, _event("evt-next-live"))


def test_the_moves_own_recheck_refuses_at_the_cap_too(tmp_path):
    """The same boundary under the move's own write lock, which C8 checked with
    the same ``>``."""
    old_key, new_key = _fake_key(), _fake_key()
    path = str(tmp_path / "recheck-at-cap.sqlite3")
    _write_1_17_spool(path, [(f"evt-old-{n}", ENDPOINT, old_key) for n in range(4)])
    spool = EventSpool(path, max_rows=4)
    spool.fingerprint_all()
    old_ref = spool_mod.key_ref(ENDPOINT, old_key)

    with pytest.raises(ValueError, match="cap of 4"):
        spool.rekey(old_ref, ENDPOINT, new_key, expected=4)
    assert spool.pair_rows(old_ref) == 4
    spool.enqueue(ENDPOINT, new_key, _event("evt-next-live"))


def test_one_row_fewer_than_the_cap_still_moves(tmp_path, monkeypatch, capsys):
    """The other side of the boundary: 3 into an empty pair capped at 4 moves,
    and the application still has room for its next event."""
    old_key, new_key, path = _rekey_backlog(tmp_path, monkeypatch, "under-cap.sqlite3",
                                            old_rows=3, live_rows=0, cap=4)
    rc, _out, err = _cli(capsys, "spool", "rekey", "--api-key", new_key, "--same-org")
    assert rc == 2 and "--confirm" in err, err
    rc, out, err = _cli(capsys, "spool", "rekey", "--api-key", new_key, "--same-org",
                        "--confirm", _confirm_token(err))
    assert rc == 0, out + err
    assert [r["key_ref"] for r in _rows(path)] == [spool_mod.key_ref(ENDPOINT, new_key)] * 3
    EventSpool(path, max_rows=4).enqueue(ENDPOINT, new_key, _event("evt-next-live"))


def test_a_pair_moved_onto_itself_is_not_refused_for_being_at_the_cap(tmp_path,
                                                                      monkeypatch, capsys):
    """A move of a pair onto itself adds no row, so it cannot fill the pair — F1
    does not apply to it, and C8's rule for it stands: refused only when the
    pair is already OVER its cap. At the cap it moves."""
    key = _fake_key()
    path = str(tmp_path / "same-pair-at-cap.sqlite3")
    _write_1_17_spool(path, [(f"evt-{n}", ENDPOINT, key) for n in range(4)])
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setenv("FOXY_BACKEND_URL", BASE)
    monkeypatch.setenv("FOXY_OLD_API_KEY", key)
    monkeypatch.setenv("FOXY_SPOOL_MAX_ROWS", "4")

    rc, _out, err = _cli(capsys, "spool", "rekey", "--api-key", key, "--same-org")
    assert rc == 2 and "--confirm" in err, err
    rc, out, err = _cli(capsys, "spool", "rekey", "--api-key", key, "--same-org",
                        "--confirm", _confirm_token(err))
    assert rc == 0, out + err



# ── iris-b1b rework 4 · F3 · drain tries the rows that are in retry backoff ──

def _in_backoff(path, until):
    """Every row as a failed attempt leaves it: counted, the reason recorded,
    and the next attempt pushed out to ``until``."""
    conn = sqlite3.connect(path)
    try:
        conn.execute("UPDATE spool_events SET attempts = 1, next_attempt_at = ?, "
                     "last_error = 'ConnectionError: the backend was down'", (until,))
        conn.commit()
    finally:
        conn.close()


def _by_id(path, prefix=""):
    return {r["event_id"]: r for r in _rows(path) if r["event_id"].startswith(prefix)}


def test_drain_tries_the_rows_that_are_in_retry_backoff(tmp_path, monkeypatch, capsys):
    """🔴 ``flush()`` honours each row's ``next_attempt_at`` and stops on a pass
    that attempts nothing. Reproduced at ``d516012``: five rows whose last
    attempt had failed got 0 POSTs from drain, which printed "delivered 0 of 5"
    and exited 1. Drain now makes the configured pair's rows due first — only
    those: another pair's rows keep their backoff, and every other column."""
    key, other = _fake_key(), _fake_key()
    path = str(tmp_path / "backoff.sqlite3")
    spool = EventSpool(path)
    for n in range(5):
        spool.enqueue(ENDPOINT, key, _event(f"evt-mine-{n}"))
    for n in range(2):
        spool.enqueue(ENDPOINT, other, _event(f"evt-theirs-{n}"))
    _in_backoff(path, time.time() + 240)
    theirs = _by_id(path, "evt-theirs-")
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setenv("FOXY_BACKEND_URL", BASE)
    posted = []
    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post", staticmethod(
        lambda endpoint, api_key, body: (posted.extend(e["event_id"] for e in body),
                                         _Accepted(body))[1]))

    rc, out, err = _cli(capsys, "spool", "drain", "--api-key", key, "--seconds", "5")

    assert sorted(posted) == [f"evt-mine-{n}" for n in range(5)], (posted, out + err)
    assert rc == 0 and "delivered 5 of 5" in out, out + err
    assert _by_id(path, "evt-theirs-") == theirs, "another pair's rows were touched"


def test_the_reset_is_one_column_of_one_pair(tmp_path):
    """F3 · what ``retry_now`` may touch: ``next_attempt_at``, of that pair.
    Nothing is written to a lease, the attempt count or ``last_error``, and
    another pair's rows are not touched at all."""
    key, other = _fake_key(), _fake_key()
    path = str(tmp_path / "reset-scope.sqlite3")
    spool = EventSpool(path)
    spool.enqueue(ENDPOINT, key, _event("evt-mine"))
    spool.enqueue(ENDPOINT, other, _event("evt-theirs"))
    _in_backoff(path, time.time() + 240)
    conn = sqlite3.connect(path)
    try:
        conn.execute("UPDATE spool_events SET leased_until = ?, leased_by = '4242:1' "
                     "WHERE event_id = 'evt-mine'", (time.time() + 60,))
        conn.commit()
    finally:
        conn.close()
    before = _by_id(path)

    assert spool.retry_now(spool_mod.key_ref(ENDPOINT, key)) == 1

    after = _by_id(path)
    assert after["evt-theirs"] == before["evt-theirs"]
    assert after["evt-mine"]["next_attempt_at"] == 0
    assert ({k: v for k, v in after["evt-mine"].items() if k != "next_attempt_at"}
            == {k: v for k, v in before["evt-mine"].items() if k != "next_attempt_at"})



# ── iris-b1b rework 4 · F5 · a blanked key is a compaction debt, whatever the pairs

def test_a_pair_rekeyed_onto_itself_leaves_no_key_in_the_file(tmp_path, monkeypatch,
                                                              capsys):
    """🔴 The move's UPDATE blanks every moved row's key, but the generation was
    bumped only for a move between two pairs — and since G1 the CLI blanks
    nothing, so legacy rows under the configured key still hold it when an
    operator rekeys that key onto itself. Reproduced at ``d516012``: 40 keys
    blanked, no debt recorded, the CLI's compaction answered "clean", and it
    printed "the old key is not left in freed space" over 29 copies of it."""
    key = _fake_key()
    path = str(tmp_path / "same-pair-plaintext.sqlite3")
    _write_1_17_spool(path, [(f"evt-{n}", ENDPOINT, key) for n in range(40)])
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setenv("FOXY_BACKEND_URL", BASE)
    monkeypatch.setenv("FOXY_OLD_API_KEY", key)

    rc, _out, err = _cli(capsys, "spool", "rekey", "--api-key", key, "--same-org")
    assert rc == 2 and "--confirm" in err, err
    rc, out, err = _cli(capsys, "spool", "rekey", "--api-key", key, "--same-org",
                        "--confirm", _confirm_token(err))

    assert rc == 0, out + err
    assert _spool_bytes(path).count(key.encode()) == 0, "the key is still in the file"
    state = EventSpool(path).compaction_state()
    assert state["generation"] >= 1 and not state["pending"], (
        f"no compaction was owed, or it was not paid: {state}")



# ── iris-b1b rework 5 · U1 · an upgraded spool owes a compaction on its first open

def _delivered_1_17_spool(path: str, key: str, rows: int = 300) -> None:
    """The ordinary upgrade: a 1.17 spool whose every row was delivered, acked
    ten at a time by a plain DELETE with no ``secure_delete``, as 1.17 acked.
    The rows are gone. Their keys are not, unless this platform's SQLite zeroes
    what it frees whatever the SDK asks (#473, `_secure_delete_on`)."""
    _write_1_17_spool(path, [(f"evt-{n}", ENDPOINT, key) for n in range(rows)])
    conn = sqlite3.connect(path)
    try:
        for start in range(0, rows, 10):
            conn.executemany("DELETE FROM spool_events WHERE event_id = ?",
                             [(f"evt-{n}",) for n in range(start, start + 10)])
            conn.commit()
    finally:
        conn.close()


def _copies(path: str, key: str) -> tuple[int, int]:
    """Copies of the key in the main file and in the WAL, apart."""
    counts = []
    for suffix in ("", "-wal"):
        try:
            with open(path + suffix, "rb") as handle:
                counts.append(handle.read().count(key.encode()))
        except FileNotFoundError:
            counts.append(0)
    return counts[0], counts[1]


def test_an_upgraded_spool_owes_a_compaction_from_its_first_open(tmp_path):
    """🔴 Debt was recorded only when blanking happened, and a spool that had
    delivered everything — the ordinary upgrade — has nothing left to blank.
    Reproduced at ``64b932d``: 300 delivered rows left 318 copies of the key,
    1.18's first open left 56 with no debt recorded, and a forced compaction
    answered "clean". Now the first open records the debt, the delivery
    thread's own unforced compaction pays it, and a later open records none."""
    key = _fake_key()
    path = str(tmp_path / "delivered-by-1-17.sqlite3")
    _delivered_1_17_spool(path, key)
    if _secure_delete_on():
        # #473 · zeroed as the DELETEs freed them. The debt is still recorded
        # on the first open and paid below: it is read off the schema, not the bytes.
        assert _copies(path, key) == (0, 0), "secure_delete is on, yet the DELETEs left the key"
    else:
        assert sum(_copies(path, key)) > 0, "the scenario needs the keys still in the file"

    spool = EventSpool(path)
    state = spool.compaction_state()
    assert state["pending"] and state["generation"] == 1, state

    assert spool.compact_if_pending() == "compacted"
    assert _copies(path, key) == (0, 0), "copies of the key left in (main file, WAL)"
    assert not EventSpool(path).compaction_state()["pending"], "a later open recorded it again"


def test_foxy_spool_compact_leaves_no_key_in_an_upgraded_spool(tmp_path, monkeypatch,
                                                               capsys):
    """🔴 The operator's one tool: at ``64b932d`` it printed "compaction: clean"
    and exited 0 with 56 copies of the key still in the file."""
    key = _fake_key()
    path = str(tmp_path / "compact-an-upgrade.sqlite3")
    _delivered_1_17_spool(path, key)
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)

    rc, out, err = _cli(capsys, "spool", "compact")

    assert rc == 0, out + err
    assert "clean" not in out + err, out + err
    assert _copies(path, key) == (0, 0), "copies of the key left in (main file, WAL)"


def test_a_forced_compaction_rebuilds_even_when_none_is_recorded_as_owed(tmp_path,
                                                                        monkeypatch, capsys):
    """(2) · "clean" is only as good as the bookkeeping. Here the bookkeeping
    says clean — the debt marked paid by hand with no rebuild, as a lost update
    would leave it — while the keys are still in the file. ``foxy spool
    compact`` asks for a rebuild, and it gets one."""
    key = _fake_key()
    path = str(tmp_path / "bookkeeping-says-clean.sqlite3")
    _delivered_1_17_spool(path, key)
    EventSpool(path)                                     # the first 1.18 open
    conn = sqlite3.connect(path)
    try:
        conn.execute("INSERT INTO spool_meta(name, value) VALUES ('compacted_generation', '1') "
                     "ON CONFLICT(name) DO UPDATE SET value = '1'")
        conn.commit()
    finally:
        conn.close()
    assert not EventSpool(path).compaction_state()["pending"]
    if _secure_delete_on():
        # #473 · no key to find, but the rebuild is still asked for and shown:
        # rc 0 and not "clean" below is "compacted", whatever the bookkeeping says.
        assert _copies(path, key) == (0, 0), "secure_delete is on, yet the DELETEs left the key"
    else:
        assert sum(_copies(path, key)) > 0
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)

    rc, out, err = _cli(capsys, "spool", "compact")

    assert rc == 0, out + err
    assert "clean" not in out + err, out + err
    assert _copies(path, key) == (0, 0), "copies of the key left in (main file, WAL)"


def test_a_spool_created_by_1_18_owes_no_compaction(tmp_path):
    """The other side of (1): a file 1.18 creates is born with ``key_ref``, so
    it records no such debt — or every new spool would be rebuilt on the
    delivery thread for nothing."""
    path = str(tmp_path / "created-by-1-18.sqlite3")
    EventSpool(path)
    state = EventSpool(path).compaction_state()
    assert not state["pending"] and state["generation"] == 0, state



# ══ iris-b1c ═══════════════════════════════════════════════════════════════
# #416's follow-ups on the spool and its commands. Each test failed at 2f4479e.

# ── item 2 · the first compaction is never the delivery thread's first pass ─

def _owing_spool(tmp_path, name, rows):
    """A 1.17 spool under a key this process holds, opened once: `rows` legacy
    rows, the first batch blanked, and so a compaction owed."""
    key = _fake_key()
    path = str(tmp_path / name)
    _write_1_17_spool(path, [(f"evt-{n}", ENDPOINT, key) for n in range(rows)])
    spool_mod.hold_key(ENDPOINT, key)
    spool = EventSpool(path)
    assert spool.compaction_state()["pending"]
    return path, spool


def test_the_first_compaction_waits_its_delay_not_the_first_pass(tmp_path, dispatcher,
                                                                 monkeypatch):
    """`_next_compact_check = 0.0` put the first VACUUM on the delivery thread's
    first pass — the write lock for ~1.5 s at the 100k cap while the app's first
    `submit`s waited — and the hourly rate limit then deferred the next one
    while the per-open migration was still blanking rows."""
    path, spool = _owing_spool(tmp_path, "first-pass.sqlite3", 10)
    clock = [1000.0]
    monkeypatch.setattr(dispatch, "_now", lambda: clock[0])
    d = dispatcher()
    d._paths.add(path)

    d._compact()
    state = spool.compaction_state()
    assert state["pending"], "the delivery thread compacted on its first pass"
    assert state["attempted_at"] == 0, "the first pass stamped the hourly clock"

    clock[0] += dispatch.COMPACT_FIRST_DELAY_SECONDS + 1
    d._compact()
    assert not spool.compaction_state()["pending"], "it never compacted after the delay"


def test_the_first_compaction_waits_for_the_migration_to_finish(tmp_path, dispatcher,
                                                               monkeypatch):
    """Past the delay, a file whose per-open migration still has rows to
    fingerprint or blank is not compacted yet — and the check spends nothing of
    the hourly rate limit, so the compaction runs as soon as the migration is
    done rather than an hour later."""
    batch = spool_mod.MIGRATE_BATCH
    path, spool = _owing_spool(tmp_path, "mid-migration.sqlite3", 2 * batch + 10)
    clock = [1000.0]
    monkeypatch.setattr(dispatch, "_now", lambda: clock[0])
    d = dispatcher()
    d._paths.add(path)
    d._compact()                                     # starts the first delay
    clock[0] += dispatch.COMPACT_FIRST_DELAY_SECONDS + 1

    d._compact()                                     # its open blanks batch 2; 10 remain
    state = spool.compaction_state()
    assert state["pending"] and state["attempted_at"] == 0, (
        "compacted, or spent the hour, while the migration was still blanking rows")

    clock[0] += dispatch.COMPACT_CHECK_SECONDS + 1
    d._compact()                                     # its open blanks the last 10
    assert not spool.compaction_state()["pending"], (
        "the migration finished and the owed compaction still did not run")


# ── item 3 · a forced compaction that did not finish stamps no clock ───────

def test_a_forced_compaction_that_did_not_finish_leaves_the_clock_alone(tmp_path):
    """`foxy spool compact` stamped the file's shared rate-limit clock when it
    CLAIMED, so a forced attempt that ended busy made the application's own
    compaction wait an hour for nothing."""
    path, spool = _owing_spool(tmp_path, "forced-busy.sqlite3", 200)
    reader = sqlite3.connect(path)
    reader.execute("BEGIN")
    reader.execute("SELECT COUNT(*) FROM spool_events").fetchone()
    try:
        assert spool.compact_if_pending(force=True) == "busy"
    finally:
        reader.rollback()
        reader.close()
    assert spool.compaction_state()["attempted_at"] == 0, (
        "a forced compaction that ended busy stamped the shared clock")
    assert spool.compact_if_pending() == "compacted", (
        "the application's compaction was deferred by a forced one that never finished")


def test_a_forced_compaction_that_completed_does_stamp_the_clock(tmp_path):
    path, spool = _owing_spool(tmp_path, "forced-done.sqlite3", 20)
    assert spool.compact_if_pending(force=True) == "compacted"
    assert spool.compaction_state()["attempted_at"] > 0


# ── item 5 · drain keeps trying for as long as --seconds allows ────────────

def _pending_pair(tmp_path, monkeypatch, name, rows):
    key = _fake_key()
    path = str(tmp_path / name)
    spool = EventSpool(path)
    for n in range(rows):
        spool.enqueue(ENDPOINT, key, _event(f"evt-{name}-{n}"))
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setenv("FOXY_BACKEND_URL", BASE)
    return key, path


def test_drain_waits_out_the_backoff_within_its_seconds(tmp_path, monkeypatch, capsys):
    """One failed attempt re-armed the backoff, `flush()` ended on the next pass
    because it attempted nothing, and drain reported "delivered 0 of 3" with
    59 of its 60 seconds unused."""
    import requests

    key, path = _pending_pair(tmp_path, monkeypatch, "drain-retry.sqlite3", 3)
    monkeypatch.setattr(spool_mod, "retry_delay", lambda attempts: 0.2)
    posts = []

    def post(endpoint, api_key, body):
        posts.append(len(body))
        if len(posts) <= 2:
            raise requests.ConnectionError("backend restarting")
        return _Accepted(body)

    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post", staticmethod(post))
    rc, out, _err = _cli(capsys, "spool", "drain", "--api-key", key, "--seconds", "20")
    assert rc == 0, out
    assert "delivered 3 of 3" in out, out
    assert len(posts) == 3 and _rows(path) == []


def test_drain_stops_at_its_seconds_and_says_what_is_left(tmp_path, monkeypatch, capsys):
    import requests

    key, path = _pending_pair(tmp_path, monkeypatch, "drain-dead.sqlite3", 2)
    monkeypatch.setattr(spool_mod, "retry_delay", lambda attempts: 0.2)
    posts = []

    def post(endpoint, api_key, body):
        posts.append(len(body))
        raise requests.ConnectionError("backend down")

    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post", staticmethod(post))
    started = time.monotonic()
    rc, out, _err = _cli(capsys, "spool", "drain", "--api-key", key, "--seconds", "1.5")
    took = time.monotonic() - started
    assert rc == 1, out
    assert "delivered 0 of 2" in out and "2 left" in out, out
    assert len(posts) >= 2, f"drain tried once in {took:.1f}s of a 1.5s budget"
    assert took < 6.0, f"drain ran {took:.1f}s against a 1.5s budget"


# ── item 7 · rekey finds rows under a key with stray whitespace ────────────

@pytest.mark.parametrize("stored, given, said", [
    ("{key} ", "{key} ", "exactly as given"),
    ("{key}", " {key} ", "surrounding whitespace removed"),
], ids=["as-configured", "stripped"])
def test_rekey_matches_the_old_key_as_given_and_stripped(stored, given, said, tmp_path,
                                                         monkeypatch, capsys):
    """Rows are fingerprinted with the key AS CONFIGURED, stray whitespace
    included, and rekey fingerprinted `old.strip()` — so a key with a trailing
    space could not be rekeyed: "No row is under that key"."""
    old, new = _fake_key(), _fake_key()
    path = str(tmp_path / "ws.sqlite3")
    _write_1_17_spool(path, [(f"evt-ws-{n}", ENDPOINT, stored.format(key=old))
                             for n in range(3)])
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setenv("FOXY_BACKEND_URL", BASE)
    monkeypatch.setenv("FOXY_OLD_API_KEY", given.format(key=old))
    rc, out, err = _cli(capsys, "spool", "rekey", "--api-key", new, "--same-org")
    assert rc == 2, out + err
    assert "would move 3 row(s)" in err, err
    assert said in err, err
    assert old not in out + err


# ── item 14 · a row with no key and no fingerprint is reported, never dropped ─

def test_a_row_nobody_can_deliver_is_reported_and_kept(tmp_path, monkeypatch, capsys):
    """A legacy row with an empty `api_key` AND an empty `key_ref` is never
    fingerprinted — `_UNFINGERPRINTED` wants a key — so it read "not
    fingerprinted yet" for good, and nothing said that no process can ever
    deliver it."""
    key = _fake_key()
    path = str(tmp_path / "orphans.sqlite3")
    _write_1_17_spool(path, [("evt-orphan-0", ENDPOINT, ""), ("evt-orphan-1", ENDPOINT, "")])
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setenv("FOXY_BACKEND_URL", BASE)

    rc, out, _err = _cli(capsys, "spool", "status", "--api-key", key)
    assert rc == 0
    assert "not fingerprinted yet" not in out, out
    assert "unfingerprintable" in out and "no process can deliver" in out, out
    rc, out, _err = _cli(capsys, "spool", "status", "--api-key", key, "--json")
    assert sum(g["unfingerprintable"] for g in json.loads(out)["groups"]) == 2, out

    health = dispatch.health(FoxyConfig.resolve(api_key=key))
    assert health["unfingerprintable"] == 2, health
    assert any("no process can ever deliver" in p for p in health["problems"]), health

    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post", staticmethod(
        lambda endpoint, api_key, body: _Accepted(body)))
    rc, out, _err = _cli(capsys, "spool", "drain", "--api-key", key)
    assert "2 row(s)" in out and "no process can deliver" in out, out
    assert len(_rows(path)) == 2, "a row nobody can deliver was dropped"


# ── item 16 · "awaiting a key" never reads as exact when it is not ─────────

def test_awaiting_a_key_says_at_least_while_rows_are_unfingerprinted(tmp_path):
    """The count is taken over fingerprinted rows, and the readout's own open
    fingerprints one batch — so for a large foreign legacy backlog doctor gave
    a partial number as if it were the whole."""
    mine, other = _fake_key(), _fake_key()
    path = str(tmp_path / "partial.sqlite3")
    _write_1_17_spool(path, [(f"evt-o-{n}", ENDPOINT, other)
                             for n in range(spool_mod.MIGRATE_BATCH + 50)])
    health = dispatch.health(FoxyConfig.resolve(api_key=mine, spool_path=path,
                                                endpoint=BASE))
    assert health["unmigrated"] > 0, health
    line = next(n for n in health["notices"] if "not configured with" in n)   # #425 item 1
    assert line.startswith(f"at least {health['awaiting_key']} event(s)"), line
    assert f"{health['unmigrated']} more" in line, line



# ── #425 item 1 · a state that needs nobody to act is a notice, not a problem ─

class _DoctorGet(_Accepted):
    """``requests.get`` for the two GETs ``foxy doctor`` makes."""

    status_code = 200

    def __init__(self, payload):
        self._payload = payload

    def json(self):
        return self._payload


def _readout(fresh, monkeypatch, path, key) -> dict:
    """What ``foxy doctor`` reads, ``dispatch.health(cfg)``, on a dispatcher that
    has delivered nothing, as a real doctor process has not."""
    monkeypatch.setattr(dispatch, "_DISPATCHER", fresh)
    return dispatch.health(FoxyConfig.resolve(api_key=key, spool_path=path, endpoint=BASE))


def _doctor(capsys, monkeypatch, fresh, path, key) -> tuple[int, str]:
    """``foxy doctor`` against ``path`` with ``key``, the network answered (ingest
    accepted, the ledger intact): its exit code and what it printed."""
    monkeypatch.setattr(dispatch, "_DISPATCHER", fresh)
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setattr(cli.requests, "post", lambda *a, **k: _Accepted(k.get("json")))
    monkeypatch.setattr(cli.requests, "get",
                        lambda *a, **k: _DoctorGet({"ok": True, "count": 1}))
    monkeypatch.setattr(cli.udp, "send_ping", lambda *a, **k: True)
    rc, out, _err = _cli(capsys, "doctor", "--api-key", key, "--backend", BASE)
    return rc, out


def test_425_rows_awaiting_another_apps_key_are_a_notice_and_doctor_exits_0(
        tmp_path, monkeypatch, capsys, dispatcher):
    """A spool two applications share: each one's readout sees the other's rows
    as "awaiting a key", for as long as both run. That line was a problem, so
    ``healthy`` was false and ``foxy doctor`` exited 1 on a normal
    configuration. It is a notice now: printed with the arrow, and the exit is 0."""
    other, mine = _fake_key(), _fake_key()
    path = str(tmp_path / "shared.sqlite3")
    spool = EventSpool(path)
    for n in range(2):
        spool.enqueue(ENDPOINT, other, _event(f"evt-other-app-{n}"))
    monkeypatch.setattr(spool_mod, "_held_keys", {})   # the other app's key: never held here

    readout = _readout(dispatcher(), monkeypatch, path, mine)
    assert readout["awaiting_key"] == 2, readout
    assert readout["healthy"] is True and readout["problems"] == [], readout["problems"]
    (line,) = [n for n in readout["notices"] if "not configured with" in n]
    assert line.startswith("2 event(s) were spooled under an API key or endpoint"), line

    rc, out = _doctor(capsys, monkeypatch, dispatcher(), path, mine)
    assert rc == 0, out
    assert f"{cli._OK} Local delivery: 2 event(s) pending in the spool." in out, out
    assert f"{cli._ARROW} {line}." in out, out
    assert f"{cli._X} {line}" not in out, out


def test_425_a_pending_compaction_is_a_notice_and_doctor_exits_0(
        tmp_path, monkeypatch, capsys, dispatcher):
    """The first 1.18.0 open of an older spool records a compaction as owed, and
    the delivery thread pays it within the hour. As a problem it failed ``foxy
    doctor`` on every freshly migrated spool for that hour. A debt nobody has
    failed to pay yet is a notice."""
    key = _fake_key()
    path = str(tmp_path / "migrated.sqlite3")
    _write_1_17_spool(path, [("evt-0", ENDPOINT, key)])
    spool_mod.hold_key(ENDPOINT, key)
    delivering = dispatcher()
    monkeypatch.setattr(delivering, "_post", lambda endpoint, api_key, body: _Accepted(body))
    delivering._flush_spool({path})          # migrated, blanked and delivered: the debt stays
    assert _rows(path) == []
    stats = EventSpool(path).stats()
    assert stats["compaction_pending"] and not stats["compaction_error"], stats

    readout = _readout(dispatcher(), monkeypatch, path, key)
    assert readout["healthy"] is True and readout["problems"] == [], readout["problems"]
    (line,) = [n for n in readout["notices"] if "may still hold old API keys" in n]
    assert "(the delivery thread compacts it within the hour)" in line, line

    rc, out = _doctor(capsys, monkeypatch, dispatcher(), path, key)
    assert rc == 0, out
    assert f"{cli._ARROW} {line}." in out, out


def test_425_a_failed_compaction_is_a_problem_and_doctor_exits_1(
        tmp_path, monkeypatch, capsys, dispatcher):
    """The other side of that line: a compaction whose last attempt FAILED is not
    paid by waiting, and the old keys stay in freed space until someone acts. It
    stays a problem, and ``foxy doctor`` exits 1."""
    key = _fake_key()
    path = str(tmp_path / "failed.sqlite3")
    spool = EventSpool(path)
    spool._set_meta(scrub_generation=1)        # a debt, the way blanking records one
    real_connect = EventSpool._connect
    with monkeypatch.context() as patch:
        patch.setattr(EventSpool, "_connect",
                      lambda self: _VacuumFails(real_connect(self)))
        assert spool.compact_if_pending(force=True) == "failed"
    stats = EventSpool(path).stats()
    assert stats["compaction_pending"] and "DatabaseError" in stats["compaction_error"], stats

    readout = _readout(dispatcher(), monkeypatch, path, key)
    assert readout["healthy"] is False
    (line,) = [p for p in readout["problems"] if "may still hold old API keys" in p]
    assert "the last attempt failed: " in line and "DatabaseError" in line, line
    assert not [n for n in readout["notices"] if "old API keys" in n], readout["notices"]

    rc, out = _doctor(capsys, monkeypatch, dispatcher(), path, key)
    assert rc == 1, out
    assert f"{cli._X} {line}." in out, out
    assert "LOCAL DELIVERY is not" in out, out


def test_425_rows_no_process_can_deliver_still_fail_doctor(
        tmp_path, monkeypatch, capsys, dispatcher):
    """A regression guard for what item 1 must not move: rows that carry neither
    a key nor a fingerprint can never be delivered, so they stay a problem and
    ``foxy doctor`` exits 1, and they are never a notice."""
    key = _fake_key()
    path = str(tmp_path / "orphan.sqlite3")
    spool = EventSpool(path)
    with spool._connection() as conn:
        conn.execute(
            "INSERT INTO spool_events(event_id, endpoint, api_key, key_ref, client_id, "
            "client_seq, payload, enqueued_at) VALUES (?, ?, '', '', ?, ?, ?, ?)",
            ("evt-orphan", ENDPOINT, "c-test", 1, json.dumps(_event("evt-orphan")),
             time.time()))

    readout = _readout(dispatcher(), monkeypatch, path, key)
    assert readout["unfingerprintable"] == 1, readout
    assert readout["healthy"] is False and readout["notices"] == [], readout
    (line,) = [p for p in readout["problems"] if "no process can ever deliver" in p]

    rc, out = _doctor(capsys, monkeypatch, dispatcher(), path, key)
    assert rc == 1, out
    assert f"{cli._X} {line}." in out, out


def test_425_the_delivery_loops_own_error_stays_a_problem(
        tmp_path, monkeypatch, capsys, dispatcher):
    """S6 · MAIN's default, kept: a pass that failed outside every spool
    delivered nothing, so it is a problem (``healthy`` false, ``foxy doctor``
    exit 1) and never a notice. A real ``foxy doctor`` is a fresh process whose
    loop never ran, so it never has this line; an application's own ``health()``
    does, while the error stands."""
    key = _fake_key()
    path = str(tmp_path / "loop.sqlite3")
    EventSpool(path)
    broken = dispatcher()
    broken._loop_error = "RuntimeError: the pass itself broke"

    readout = _readout(broken, monkeypatch, path, key)
    assert readout["healthy"] is False
    (line,) = [p for p in readout["problems"] if "delivery loop" in p]
    assert not [n for n in readout["notices"] if "delivery loop" in n], readout["notices"]

    rc, out = _doctor(capsys, monkeypatch, broken, path, key)
    assert rc == 1, out
    assert f"{cli._X} {line}." in out, out


#: ``health()``'s keys and types as iris-b5 left them: the contract. Adding a key
#: is allowed; renaming or retyping one is not.
_HEALTH_CONTRACT = {
    "healthy": bool, "problems": list, "thread_alive": bool, "wedged": bool,
    "heartbeat_age": (float, type(None)), "beats": int, "starts": int,
    "wedged_restarts": int, "pending": int, "oldest_pending_age": (float, type(None)),
    "unknown_age": int, "awaiting_key": int, "unmigrated": int,
    "unfingerprintable": int, "refused_writes": int, "last_error": (str, type(None)),
    "compaction_errors": dict, "spools": list,
}


def test_425_health_keeps_every_key_and_type_and_adds_notices(tmp_path, dispatcher):
    path = str(tmp_path / "contract.sqlite3")
    EventSpool(path).enqueue(ENDPOINT, _fake_key(), _event("evt-contract"))
    readout = dispatcher().health({path})
    expected = set(_HEALTH_CONTRACT) | {"notices"}
    assert set(readout) == expected, sorted(set(readout) ^ expected)
    for key, kind in _HEALTH_CONTRACT.items():
        assert isinstance(readout[key], kind), (key, type(readout[key]))
    assert isinstance(readout["notices"], list)
    assert all(isinstance(notice, str) for notice in readout["notices"])


# ── #425 item 15 · an elevated process's own spool is locked down too ─────────

_ADMINISTRATORS = "S-1-5-32-544"
_A_USER = "S-1-5-21-1111111111-2222222222-3333333333-1002"


@pytest.mark.parametrize("owner, elevated, created_here, expected", [
    (_A_USER, False, False, f"D:P(A;;FA;;;{_A_USER})"),
    (_A_USER, True, True, f"D:P(A;;FA;;;{_A_USER})"),
    (_ADMINISTRATORS, True, True, f"D:P(A;;FA;;;{_ADMINISTRATORS})(A;;FA;;;{_A_USER})"),
    (_ADMINISTRATORS, True, False, None),
    (_ADMINISTRATORS, False, True, None),
    (_A_FOREIGN_OWNER, True, True, None),
], ids=["owned-by-the-user", "owned-by-the-user-elevated",
        "administrators-elevated-created-here", "administrators-elevated-not-created-here",
        "administrators-not-elevated", "another-account"])
def test_425_the_dacl_for_each_case(owner, elevated, created_here, expected):
    """The pure decision. The fourth row is C2's guard for item 15: an
    administrator running ``foxy doctor`` elevated is elevated too, and an
    elevated service's spool is Administrators-owned too; only the process that
    created the file may rewrite it."""
    assert spool_mod._windows_dacl(owner, _A_USER, elevated, created_here) == expected


class _RecordingCall:
    """One advapi32 function, answered with success and recorded per thread, so
    another test's lingering delivery thread cannot be read as this test's call."""

    def __init__(self):
        self.calls = []

    def __call__(self, *args):
        self.calls.append((threading.get_ident(), args))
        return 1

    def mine(self):
        me = threading.get_ident()
        return [args for thread, args in self.calls if thread == me]


class _RecordingAdvapi32:
    def __init__(self):
        self.ConvertStringSecurityDescriptorToSecurityDescriptorW = _RecordingCall()
        self.SetFileSecurityW = _RecordingCall()


def _elevated_run(monkeypatch, owner=_ADMINISTRATORS):
    """An elevated process, as far as ``_restrict_to_owner_windows`` can see: the
    owner lookup and the elevation check stand in, and advapi32's two DACL calls
    are recorded instead of made. Fresh module state, so nothing leaks."""
    import ctypes
    fake = _RecordingAdvapi32()
    real_windll = ctypes.WinDLL
    monkeypatch.setattr(ctypes, "WinDLL", lambda name, **kwargs: (
        fake if name == "advapi32" else real_windll(name, **kwargs)))
    monkeypatch.setattr(spool_mod, "_file_owner_sid_windows", lambda _path: owner)
    monkeypatch.setattr(spool_mod, "_windows_user_sid", lambda: _A_USER)
    monkeypatch.setattr(spool_mod, "_windows_elevated", lambda: True)
    monkeypatch.setattr(spool_mod, "_created_here", {})
    monkeypatch.setattr(spool_mod, "_announced", set())
    return fake


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows DACL")
def test_425_the_sddl_handed_to_windows_is_exactly_the_expected_one(tmp_path, monkeypatch):
    path = str(tmp_path / "elevated.sqlite3")
    fake = _elevated_run(monkeypatch)
    spool_mod._create_spool_file(path)
    spool_mod._restrict_to_owner_windows(path)
    (convert,) = fake.ConvertStringSecurityDescriptorToSecurityDescriptorW.mine()
    assert convert[0] == f"D:P(A;;FA;;;S-1-5-32-544)(A;;FA;;;{_A_USER})", convert
    (written,) = fake.SetFileSecurityW.mine()
    assert written[0] == path and written[1] == 0x00000004 | 0x80000000, written


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows DACL")
def test_425_the_info_line_appears_once_per_path(tmp_path, monkeypatch, caplog):
    """The -wal and -shm are recreated all the time, and each is locked down
    again; the INFO line is said once for each path, not once per rewrite."""
    path = str(tmp_path / "announced.sqlite3")
    fake = _elevated_run(monkeypatch)
    spool_mod._create_spool_file(path)
    with caplog.at_level(logging.INFO, logger="foxy_audit"):
        for candidate in (path, path, path + "-wal", path + "-wal", path + "-shm"):
            spool_mod._restrict_to_owner_windows(candidate)
    said = [r.getMessage() for r in caplog.records
            if r.levelno == logging.INFO and "Administrators" in r.getMessage()]
    for candidate in (path, path + "-wal", path + "-shm"):
        assert len([m for m in said if m.startswith(f"foxy-audit: {candidate} ")]) == 1, said
    assert len(said) == 3, said
    assert len(fake.SetFileSecurityW.mine()) == 5, "every call wrote; only the first per path spoke"


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows DACL")
def test_425_an_elevated_spool_this_process_created_is_administrators_and_its_user_on_windows(
        tmp_path, monkeypatch):
    """End to end, the real write, read back independently (``icacls``): a spool
    ``EventSpool`` creates in a process that runs elevated. This laptop's run is
    not elevated, so the owner lookup and the elevation check stand in for an
    elevated one (``raising=False``, so the base runs this too and keeps the
    inherited entries); the entries name the real user, so nobody is locked out.
    The owner's elevated check covers the rest."""
    monkeypatch.setattr(spool_mod, "_created_here", {}, raising=False)
    monkeypatch.setattr(spool_mod, "_announced", set(), raising=False)
    monkeypatch.setattr(spool_mod, "_secured", {})
    monkeypatch.setattr(spool_mod, "_file_owner_sid_windows", lambda _path: _ADMINISTRATORS)
    monkeypatch.setattr(spool_mod, "_windows_elevated", lambda: True, raising=False)
    path = str(tmp_path / "elevated-real.sqlite3")

    EventSpool(path)

    aces, out = _icacls_aces(path)
    me = subprocess.run(["whoami"], capture_output=True, text=True,
                        check=True).stdout.strip().lower()
    assert sorted(aces) == sorted(["builtin\\administrators:(f)", f"{me}:(f)"]), out


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows DACL")
@pytest.mark.parametrize("how", ["made-by-another-process", "replaced-since"])
def test_425_an_administrators_owned_file_this_process_did_not_create_keeps_its_access_on_windows(
        how, tmp_path, monkeypatch):
    """C2 for item 15, on the real file: owned by Administrators, this process
    elevated, but the file is not one it created (another process made it, or
    the one it made has been replaced since), so its access is untouched."""
    monkeypatch.setattr(spool_mod, "_created_here", {}, raising=False)
    monkeypatch.setattr(spool_mod, "_secured", {})
    path = str(tmp_path / "not-created-here.sqlite3")
    if how == "replaced-since":
        EventSpool(path)                     # this process's own spool ...
        os.remove(path)                      # ... replaced since, by someone else
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("x")
    before, _out = _icacls_aces(path)
    monkeypatch.setattr(spool_mod, "_file_owner_sid_windows", lambda _path: _ADMINISTRATORS)
    monkeypatch.setattr(spool_mod, "_windows_elevated", lambda: True, raising=False)

    spool_mod._restrict_to_owner(path)

    after, out = _icacls_aces(path)
    assert after == before, f"the DACL of a file this process did not create was rewritten:\n{out}"


@pytest.mark.skipif(sys.platform != "win32", reason="the exclusive create is Windows-only")
def test_425_the_sdk_knows_which_spool_files_it_created_on_windows(tmp_path, monkeypatch):
    """S3 · the main file is created exclusively, so exactly one opener is its
    creator; its -wal and -shm go with it. A file another process made is not
    this process's, and neither is one that replaced this process's file."""
    monkeypatch.setattr(spool_mod, "_created_here", {})
    mine = str(tmp_path / "mine.sqlite3")
    EventSpool(mine).enqueue(ENDPOINT, _fake_key(), _event("evt-mine"))
    for candidate in (mine, mine + "-wal", mine + "-shm"):
        assert spool_mod._created_by_this_process(candidate), candidate

    theirs = str(tmp_path / "theirs.sqlite3")
    _write_1_17_spool(theirs, [])            # made by sqlite3 directly: another process
    EventSpool(theirs)
    for candidate in (theirs, theirs + "-wal", theirs + "-shm"):
        assert not spool_mod._created_by_this_process(candidate), candidate

    os.remove(mine)
    _write_1_17_spool(mine, [])              # replaced since, by someone else
    for candidate in (mine, mine + "-wal", mine + "-shm"):
        assert not spool_mod._created_by_this_process(candidate), candidate


# ── #457 · after a restart, this user's elevated spool still locks its siblings down ──


@pytest.mark.parametrize("sddl, mine", [
    (f"D:P(A;;FA;;;BA)(A;;FA;;;{_A_USER})", True),                    # as Windows reads it back
    (f"D:P(A;;FA;;;{_ADMINISTRATORS})(A;;FA;;;{_A_USER})", True),       # as the SDK writes it
    (f"D:(A;;FA;;;BA)(A;;FA;;;{_A_USER})", False),                      # not protected
    (f"D:P(A;;FA;;;BA)(A;;FA;;;{_A_FOREIGN_OWNER})", False),            # another account's spool
    (f"D:P(A;;FA;;;{_A_USER})(A;;FA;;;BA)", False),                     # not the order the SDK writes
    (f"D:P(A;;FA;;;BA)(A;;FA;;;{_A_USER})(A;;FR;;;WD)", False),         # an entry more
    (f"D:P(A;;FA;;;{_A_USER})", False),                                 # owner-only: not elevated
    (f"D:P(A;ID;FA;;;BA)(A;ID;FA;;;{_A_USER})", False),                 # inherited entries
], ids=["read-back", "as-written", "unprotected", "another-account", "reordered", "extra-entry",
        "owner-only", "inherited"])
def test_457_only_exactly_this_users_two_entries_make_a_spool_this_users_own(sddl, mine):
    assert spool_mod._is_this_users_elevated_dacl(sddl, _A_USER) is mine


def _set_dacl(path: str, sddl: str) -> None:
    """Write ``sddl`` as the protected DACL of ``path``, as the SDK writes one."""
    import ctypes
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    advapi32.SetFileSecurityW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
    sd = ctypes.c_void_p()
    assert advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ctypes.byref(sd), None)
    try:
        assert advapi32.SetFileSecurityW(path, 0x00000004 | 0x80000000, sd), ctypes.get_last_error()
    finally:
        kernel32.LocalFree(sd)


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows DACL")
def test_457_the_dacl_is_read_from_the_spool_file_for_its_siblings_too(tmp_path):
    """The real reader, on this laptop, unelevated: a file this user owns can carry any DACL its owner writes."""
    user = spool_mod._windows_user_sid()
    path = str(tmp_path / "read.sqlite3")
    open(path, "w").close()
    assert not spool_mod._carries_this_users_dacl(path, user), "an inherited DACL is not this user's"
    _set_dacl(path, f"D:P(A;;FA;;;{_ADMINISTRATORS})(A;;FA;;;{user})")
    assert spool_mod._file_dacl_sddl_windows(path) == f"D:P(A;;FA;;;BA)(A;;FA;;;{user})"
    for candidate in (path, path + "-wal", path + "-shm"):
        assert spool_mod._carries_this_users_dacl(candidate, user), candidate
    _set_dacl(path, f"D:P(A;;FA;;;{user})")
    assert not spool_mod._carries_this_users_dacl(path + "-wal", user)
    assert not spool_mod._carries_this_users_dacl(str(tmp_path / "gone.sqlite3-wal"), user)


def _restarted_elevated(monkeypatch):
    """An elevated process of this user that did NOT create the spool: the owner lookup says Administrators for
    every file, the elevation check says yes, and the record of what this process created is empty."""
    monkeypatch.setattr(spool_mod, "_created_here", {})
    monkeypatch.setattr(spool_mod, "_secured", {})
    monkeypatch.setattr(spool_mod, "_announced", set())
    monkeypatch.setattr(spool_mod, "_file_owner_sid_windows", lambda _path: _ADMINISTRATORS)
    monkeypatch.setattr(spool_mod, "_windows_elevated", lambda: True)


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows DACL")
def test_457_a_restarted_elevated_process_locks_down_the_siblings_it_recreates(tmp_path, monkeypatch):
    """#457 option 2, end to end on real files. The spool file carries the two entries an elevated process of
    this user wrote when it created it; after a restart SQLite recreates `-wal` and `-shm` with the directory's
    inherited access. They used to keep it, readable by every local user who can read the directory. Now they get
    the spool file's two entries, read back independently with `icacls`."""
    user = spool_mod._windows_user_sid()
    path = str(tmp_path / "restarted.sqlite3")
    for candidate in (path, path + "-wal", path + "-shm"):
        open(candidate, "w").close()
    _set_dacl(path, f"D:P(A;;FA;;;{_ADMINISTRATORS})(A;;FA;;;{user})")
    inherited, _out = _icacls_aces(path + "-wal")
    assert len(inherited) > 2, "precondition: the sibling carries its directory's entries"
    _restarted_elevated(monkeypatch)

    spool_mod._restrict_to_owner(path)

    me = subprocess.run(["whoami"], capture_output=True, text=True, check=True).stdout.strip().lower()
    for candidate in (path, path + "-wal", path + "-shm"):
        aces, out = _icacls_aces(candidate)
        assert sorted(aces) == sorted(["builtin\\administrators:(f)", f"{me}:(f)"]), out


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows DACL")
@pytest.mark.parametrize("spool_dacl", ["another-account", "owner-only", "inherited"])
def test_457_a_spool_that_is_not_this_users_keeps_its_siblings_access(spool_dacl, tmp_path, monkeypatch):
    """C2 holds: a spool file naming another account (a service's, opened by an administrator elevated), one
    with this user's single entry, or one with inherited access, leaves the siblings exactly as they are."""
    user = spool_mod._windows_user_sid()
    path = str(tmp_path / "theirs.sqlite3")
    for candidate in (path, path + "-wal"):
        open(candidate, "w").close()
    if spool_dacl == "another-account":
        _set_dacl(path, f"D:P(A;;FA;;;{_ADMINISTRATORS})(A;;FA;;;{_A_FOREIGN_OWNER})")
    elif spool_dacl == "owner-only":
        _set_dacl(path, f"D:P(A;;FA;;;{user})")
    before, _out = _icacls_aces(path + "-wal")
    _restarted_elevated(monkeypatch)

    spool_mod._restrict_to_owner(path + "-wal")

    after, out = _icacls_aces(path + "-wal")
    assert after == before, out

