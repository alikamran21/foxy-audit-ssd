"""#327 — delivery must not be unobservable, unbounded, or unrecoverable.

Three defects, one predicate. None of them is #157, which is CLOSED: the wrap
and the ``tuple()`` snapshot are in ``dispatch.py`` and pinned by
``test_response_policy.py``. Nothing here is about LOSING evidence —
``spool.enqueue`` commits to SQLite/WAL on the caller's thread before
``submit()`` returns and rows are deleted only on ``ack``, so the backlog is
durable. What it is not is BOUNDED, OBSERVABLE, or SELF-HEALING:

  1. a thread that is ``is_alive()`` but making no progress is never replaced,
     because ``_ensure_worker`` asks only whether it is alive;
  2. the spool has no row cap and receipts are never pruned by anything, so the
     failure mode is monotonic disk growth on the customer's machine;
  3. every failure logs at ``log.debug`` and no caller can ask whether delivery
     is working.

⚠ THE EVICTION POLICY IS ASSERTED HERE, NOT LEFT TO THE IMPLEMENTATION. A bound
implies a rule for what happens at the bound, and on an evidence product an
evicted row is evidence that will never be delivered and that nobody will ever
know was dropped. So the spool REFUSES the new write and says so; it does not
silently drop the oldest. ``spool_receipts`` are acknowledgements rather than
evidence, and those ARE pruned by age.

⚠ AND THE HEALTH SURFACE IS LOCAL-ONLY, which is also asserted here. A new key
in ``event_metadata`` walks into ``_DEGRADE_LADDER`` and the backend's strict
allowlist, so an observability fix that caused a 422 would be an evidence
OUTAGE — worse than the bug it reports.

Run with:  cd sdk && python -m pytest tests/test_delivery_health.py -q
"""

from __future__ import annotations

import atexit
import dataclasses
import os
import json
import logging
import sqlite3
import threading
import time

import pytest

from foxy_audit import FoxyClient, dispatch, spool as spool_mod
from foxy_audit.config import FoxyConfig
from foxy_audit.spool import EventSpool

ENDPOINT = "http://127.0.0.1:8000/v1/logs/batch"


@pytest.fixture
def dispatcher():
    """A dispatcher that cannot outlive the test.

    ``AsyncDispatcher.__init__`` registers ``self.flush`` with ``atexit``, so an
    instance built in a test still runs at interpreter exit over whatever paths
    the test left behind. Mirrors the fixture in ``test_response_policy.py``.
    """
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


class _DoctorGet(_Accepted):
    """``requests.get`` for the two GETs ``foxy doctor`` makes."""

    status_code = 200

    def __init__(self, payload):
        self._payload = payload

    def json(self):
        return self._payload


def _event(event_id: str) -> dict:
    return {"event_id": event_id, "client_id": "c-test"}


def _spool_dump(path: str) -> list[dict]:
    """Every row still in the spool, with the columns that decide its fate.

    ⚠ THIS EXISTS BECAUSE "4 event(s) survived" WAS UNDIAGNOSABLE (#336).
    The drain guard below failed once on a CI runner and passed on the re-run,
    and the count was the only thing it said. A row left behind by the at-exit
    drain is in exactly one of three states, and they mean opposite things:

      * ``next_attempt_in`` positive — it is BACKING OFF after a failed POST,
        which the drain honours deliberately. Then ``last_error`` says why, and
        the defect is whatever produced that error rather than the drain.
      * ``leased_for`` positive with ``next_attempt_in`` at or below zero — a
        reservation outlived its holder and the drain did not ignore it, which
        is the regression this guard exists for.
      * neither — the row was due, unheld, and never attempted: a budget or a
        loop bound cut the pass short.

    A count cannot tell those apart, so a re-run is the only move left and
    "flaky" the only verdict available. Printing the rows makes the next
    occurrence readable from the log of the run that produced it.

    Read on a connection of its own rather than through ``EventSpool``: a
    guard's diagnostic must not be answered by the object under test.
    """
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(
            "SELECT event_id, attempts, next_attempt_at, leased_until, "
            "last_error FROM spool_events ORDER BY rowid").fetchall()
    finally:
        conn.close()
    now = time.time()
    # Relative to now, because an absolute epoch in a failure message is a
    # number the reader has to subtract before it says anything.
    return [{"event_id": row["event_id"], "attempts": row["attempts"],
             "next_attempt_in": round(row["next_attempt_at"] - now, 3),
             "leased_for": round(row["leased_until"] - now, 3),
             "last_error": row["last_error"]} for row in rows]


def _spool_written_by_1_14_0(path: str, event_ids) -> None:
    """A spool file exactly as a version before 1.15.0 left it.

    ⚠ BUILT BY CREATING THE OLD SCHEMA, NOT BY ``UPDATE``-ing the new one. The
    population this guard is about is customers UPGRADING with a backlog, and
    the thing that puts a 0 in ``enqueued_at`` is ``_init_db``'s ``ALTER TABLE
    … DEFAULT 0`` running against a file that predates the column. Setting the
    column to 0 by hand would test the same value arrived at a different way,
    and would not notice if the migration itself stopped producing it.
    """
    conn = sqlite3.connect(path)
    try:
        conn.executescript(
            """
            CREATE TABLE spool_events (
                event_id TEXT PRIMARY KEY,
                endpoint TEXT NOT NULL,
                api_key TEXT NOT NULL,
                client_id TEXT NOT NULL,
                client_seq INTEGER NOT NULL,
                payload TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at REAL NOT NULL DEFAULT 0,
                last_error TEXT
            );
            """
        )
        for seq, event_id in enumerate(event_ids, start=1):
            conn.execute(
                "INSERT INTO spool_events(event_id, endpoint, api_key, client_id, "
                "client_seq, payload) VALUES (?, ?, ?, ?, ?, ?)",
                (event_id, ENDPOINT, "k", "c-test", seq,
                 json.dumps(_event(event_id), sort_keys=True)))
        conn.commit()
    finally:
        conn.close()


@pytest.fixture
def clock(monkeypatch):
    """Drive ``dispatch._now`` by hand.

    ⚠ THESE GUARDS ARE ABOUT A DURATION, AND A DURATION ASSERTED WITH
    ``time.sleep`` IS ASSERTED WITH A MARGIN. A margin that holds on an idle
    machine is the guard that goes red on a loaded CI runner and gets written
    off as flaky — which is how a real regression gets ignored later. One of
    these did exactly that: green fifteen runs alone, red once inside the full
    suite, on nothing but scheduling noise.

    So the clock is injected and the tests step it. What stays real is the
    threading — a wedged worker is a genuinely blocked thread here, not a
    simulated one, because that is the thing under test.
    """
    now = [1000.0]
    monkeypatch.setattr(dispatch, "_now", lambda: now[0])

    def advance(seconds):
        now[0] += seconds

    advance.value = now
    return advance


# ── 1 · a wedged thread is detected and replaced ────────────────────────────

def test_a_thread_that_is_alive_but_not_progressing_is_replaced(dispatcher, monkeypatch,
                                                                clock):
    """THE deliverable. Nothing in the suite covered this before.

    ``_ensure_worker`` restarts on ``is_alive()``, and ``is_alive()`` is TRUE for
    a thread blocked forever inside the loop body. With ``sqlite3.connect(
    timeout=30.0)`` plus ``PRAGMA busy_timeout=30000`` a contended spool blocks
    ~30 seconds per connection, per path, per iteration — and a genuinely stuck
    one blocks for the life of the process, invisibly, with the restart that was
    supposed to rescue it looking straight at a live thread and returning.

    ``is_alive()`` is therefore necessary and not sufficient. Liveness has to
    mean PROGRESS, which needs a monotonic heartbeat the loop bumps itself.
    """
    from foxy_audit import org_policy
    monkeypatch.setattr(org_policy, "tick", lambda *a, **k: None)

    d = dispatcher()
    d.flush_interval = 0.01
    d.wedge_after = 60.0
    entered, release = threading.Event(), threading.Event()

    def hang(holder=None):
        entered.set()
        release.wait(30)          # alive, and going nowhere
        return 0

    d._flush_spool = hang
    try:
        d._ensure_worker()
        assert entered.wait(5), "the worker never started"
        first = d._thread
        assert first is not None and first.is_alive()

        clock(180)                # three times wedge_after, and not one beat
        d._ensure_worker()        # exactly what the next submit()/resume() calls

        assert d._thread is not first, (
            "a hung thread is still is_alive(), so nothing ever replaced it — "
            "every later event waits on a thread that will never move again")
        assert d._thread.is_alive(), "the replacement is not running"
        # ⚠ NOT JOINED. The old thread is a daemon and dies with the process;
        # joining it here would block the caller's NEXT audited call for as long
        # as the wedge lasts, which is the failure being fixed, relocated.
        assert first.is_alive(), "the wedged thread was joined on the hot path"
    finally:
        d._shutdown = True
        release.set()


def test_a_progressing_thread_is_never_replaced(dispatcher, monkeypatch, clock):
    """The other half, and the one that keeps the fix from being a thread bomb.

    A dispatcher that is merely IDLE is not wedged: it beats once per
    ``flush_interval`` whether or not there was anything to send.
    """
    from foxy_audit import org_policy
    monkeypatch.setattr(org_policy, "tick", lambda *a, **k: None)

    d = dispatcher()
    d.flush_interval = 0.001
    d.wedge_after = 60.0
    beaten = threading.Event()

    def working(holder=None):
        beaten.set()
        return 0

    d._flush_spool = working
    try:
        d._ensure_worker()
        first = d._thread
        assert beaten.wait(5), "the worker never reached the loop body"
        # The clock moves far past wedge_after, but the worker keeps beating
        # against the same clock — so its heartbeat stays current and it is
        # busy, not wedged. That is the distinction the whole fix rests on.
        #
        # ⚠ WAIT FOR AN ACTUAL BEAT BETWEEN STEPS. The clock is stepped
        # instantly while the worker beats on real time, so a tight loop can
        # advance 90 s of fake time before the thread is scheduled once — and
        # then this test fails on ITS OWN impatience rather than on the
        # dispatcher. Observing the beat counter move is the synchronisation
        # that makes "it is still beating" a fact rather than a hope.
        for _ in range(5):
            clock(30)
            seen = d._beats
            deadline = time.time() + 5
            while d._beats == seen and time.time() < deadline:
                time.sleep(0.001)
            assert d._beats > seen, "the worker stopped beating"
            d._ensure_worker()
        assert d._thread is first, "an idle-but-beating thread was replaced"
        assert d.health()["wedged_restarts"] == 0
    finally:
        d._shutdown = True


def test_a_permanent_wedge_does_not_start_threads_without_limit(dispatcher,
                                                                monkeypatch, clock):
    """⚠ THE FIX MUST NOT REINTRODUCE THE PREDICATE IT CLOSES.

    If whatever wedged the first thread is still there — a spool file another
    process holds, a filesystem that stopped answering — the replacement wedges
    too. At a flat threshold that starts one more thread every ``wedge_after``
    for as long as the condition lasts, and none of them can retire, because a
    thread blocked below the generation check never reaches it again. Roughly
    thirty threads an hour, indefinitely: a new unbounded resource, created by
    the fix for unboundedness.

    So a replacement that never got past its first loop iteration doubles the
    threshold. Asserted through behaviour rather than through the counter: after
    one such replacement, an interval that WOULD have tripped the base threshold
    must not trip the doubled one.
    """
    from foxy_audit import org_policy
    monkeypatch.setattr(org_policy, "tick", lambda *a, **k: None)

    d = dispatcher()
    d.flush_interval = 0.01
    d.wedge_after = 60.0
    entered, release = threading.Event(), threading.Event()

    def hang(holder=None):
        entered.set()
        release.wait(30)
        return 0

    d._flush_spool = hang
    try:
        d._ensure_worker()
        assert entered.wait(5), "the worker never started"
        clock(90)
        d._ensure_worker()                     # first replacement
        replacement = d._thread
        assert d._starts == 2, "the wedge was not detected at all"
        assert entered.wait(5), "the replacement never reached the loop body"

        clock(90)                              # past wedge_after, inside 2x
        d._ensure_worker()
        assert d._thread is replacement, (
            "the threshold did not back off — a permanent wedge starts a new "
            "thread every wedge_after, for as long as it lasts")

        clock(90)                              # now past 2x as well
        d._ensure_worker()
        assert d._thread is not replacement, \
            "backing off must delay a replacement, never prevent one"
    finally:
        d._shutdown = True
        release.set()


def test_a_thread_that_ran_before_stopping_is_replaced_at_the_base_threshold(
        dispatcher, monkeypatch, clock):
    """The other side of the backoff, and the reason it is keyed on PROGRESS
    rather than on a count of replacements: a worker that delivered happily for
    hours and only then stopped is a transient, and must not inherit a penalty
    earned by an earlier outage."""
    from foxy_audit import org_policy
    monkeypatch.setattr(org_policy, "tick", lambda *a, **k: None)

    d = dispatcher()
    d.flush_interval = 0.001
    d.wedge_after = 60.0
    stuck, release = threading.Event(), threading.Event()
    passes = {"n": 0}

    def work(holder=None):
        passes["n"] += 1
        if passes["n"] > 3:                    # ran for a while, then stopped
            stuck.set()
            release.wait(30)
        return 0

    d._flush_spool = work
    try:
        d._ensure_worker()
        assert stuck.wait(5), "the worker never got past its first passes"
        assert d._beats > 1, "the loop did not iterate before blocking"
        clock(90)
        d._ensure_worker()
        assert d._starts == 2, "the wedge was not detected"
        assert d._wedge_backoff == 1, \
            "a thread that made progress before stopping was penalised"
    finally:
        d._shutdown = True
        release.set()


def test_a_superseded_thread_retires_itself(dispatcher, monkeypatch, clock):
    """A replacement must not mean a thread leak.

    The wedge check cannot distinguish "hung" from "slower than the threshold" —
    nothing can, from outside. So a false positive has to be CHEAP: the old
    thread asks whether it is still the current one at the top of every
    iteration and retires when it is not. Without that, a spool contended past
    the threshold would cost one permanent thread per detection, for the life of
    the process, each one still opening every spool on every pass.
    """
    from foxy_audit import org_policy
    monkeypatch.setattr(org_policy, "tick", lambda *a, **k: None)

    d = dispatcher()
    d.flush_interval = 0.01
    d.wedge_after = 60.0
    entered, release = threading.Event(), threading.Event()

    def hang(holder=None):
        entered.set()
        release.wait(30)
        return 0

    d._flush_spool = hang
    try:
        d._ensure_worker()
        assert entered.wait(5)
        first = d._thread
        clock(180)
        d._ensure_worker()
        assert d._thread is not first, "no replacement was started"
        release.set()                   # the "wedge" turns out to have been slow
        first.join(timeout=10)
        assert not first.is_alive(), \
            "the superseded thread runs forever alongside its replacement"
    finally:
        d._shutdown = True
        release.set()


# ── 2 · the spool has a bound, and evidence is never evicted ────────────────

def test_the_spool_refuses_at_its_cap_rather_than_evicting_evidence(tmp_path):
    """THE POLICY DECISION, asserted rather than described.

    Any bound implies a rule for what happens at the bound. Dropping the oldest
    row would be silent and permanent: that event is evidence, it would never be
    delivered, and nothing anywhere would record that it had existed. Refusing
    the new write is loud, recoverable, and leaves the operator holding an event
    they can still see fail.
    """
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path, max_rows=3)
    for n in range(3):
        spool.enqueue(ENDPOINT, "k", _event(f"e{n}"))

    with pytest.raises(spool_mod.SpoolFull):
        spool.enqueue(ENDPOINT, "k", _event("e3"))

    assert [r["event_id"] for r in spool.due(10)] == ["e0", "e1", "e2"], \
        "the spool evicted evidence to make room for a newer event"
    assert not spool.has("e3"), "the refused event was stored anyway"


def test_a_full_spool_still_returns_an_event_it_already_holds(tmp_path):
    """Re-enqueue is idempotent replay, not a new write.

    ``submit`` re-enqueues on every call and ``enqueue`` returns the stored row
    when the id is already present. Checking the cap before that lookup would
    make a full spool start raising about events it is already holding.
    """
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path, max_rows=2)
    first = spool.enqueue(ENDPOINT, "k", _event("a"))
    spool.enqueue(ENDPOINT, "k", _event("b"))
    again = spool.enqueue(ENDPOINT, "k", _event("a"))
    assert again == first


def test_receipts_are_pruned_by_age_and_events_are_not(tmp_path):
    """Receipts are acknowledgements; spooled events are evidence.

    ``spool_receipts`` is written on every ack and deleted by nothing, on the
    fully healthy path — it is the table that grows forever on a customer's disk
    when everything is working. It is safe to prune because it records that
    something already arrived. ``spool_events`` is NOT pruned by age: an
    undelivered event is evidence, and expiring it is the eviction this design
    refuses.
    """
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path, receipt_ttl=100.0)
    spool.enqueue(ENDPOINT, "k", _event("old"))
    spool.ack(spool.due(10), {"status": "accepted"})
    assert spool.receipt("old") is not None

    with spool._connection() as conn:
        conn.execute("UPDATE spool_receipts SET received_at = ?", (time.time() - 1000,))
    # An undelivered event, as old as the stale receipt.
    spool.enqueue(ENDPOINT, "k", _event("undelivered"))
    with spool._connection() as conn:
        conn.execute("UPDATE spool_events SET enqueued_at = ? WHERE event_id = ?",
                     (time.time() - 1000, "undelivered"))

    spool.enqueue(ENDPOINT, "k", _event("new"))
    spool.ack([r for r in spool.due(10) if r["event_id"] == "new"],
              {"status": "accepted"})

    assert spool.receipt("old") is None, "receipts are never pruned by anything"
    assert spool.receipt("new") is not None, "the fresh receipt was pruned too"
    assert spool.has("undelivered"), \
        "an undelivered event expired by age — that is evidence, silently gone"


# ── 3 · a caller can ask whether delivery is working ────────────────────────

def test_health_reports_a_backlog_the_dispatcher_is_not_draining(dispatcher, tmp_path):
    """The signal that did not exist. A customer could learn something was wrong
    only via ``audit_required=True`` and a ``TimeoutError``, which says "no
    receipt" and never "the dispatcher is dead"."""
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    spool.enqueue(ENDPOINT, "k", _event("a"))
    with spool._connection() as conn:
        conn.execute("UPDATE spool_events SET enqueued_at = ?", (time.time() - 7200,))

    d = dispatcher()
    d._paths = {path}
    health = d.health()

    assert health["pending"] == 1
    assert health["oldest_pending_age"] >= 7200
    assert health["healthy"] is False
    assert health["problems"], "an undrained two-hour backlog reported no problem"


def test_health_on_a_quiet_process_is_healthy_and_says_so(dispatcher, tmp_path):
    path = str(tmp_path / "spool.sqlite3")
    EventSpool(path)
    d = dispatcher()
    d._paths = {path}
    health = d.health()
    assert health["pending"] == 0
    assert health["healthy"] is True
    assert health["problems"] == []


def test_a_refused_write_is_visible_through_health(dispatcher, tmp_path):
    """Refusing without reporting would be the same defect wearing a bound."""
    path = str(tmp_path / "spool.sqlite3")
    cfg = dataclasses.replace(
        FoxyConfig.resolve(api_key="foxy_sk_test", spool_path=path,
                           endpoint="http://127.0.0.1:8000"),
        spool_max_rows=1)

    d = dispatcher()
    # No worker: the subject is what submit RECORDS about a refusal, and a real
    # thread here would spend the test POSTing at a port nothing is listening on.
    d._ensure_worker = lambda: None
    d.submit(cfg, _event("a"))
    with pytest.raises(spool_mod.SpoolFull):
        d.submit(cfg, _event("b"))

    health = d.health()
    assert health["refused_writes"] == 1
    assert health["healthy"] is False
    assert any("refus" in problem.lower() for problem in health["problems"])


def test_the_module_level_health_reads_the_configured_spool(tmp_path):
    """``foxy doctor`` runs in a FRESH process, where the module dispatcher has
    seen nothing — so health has to be able to look at a configured path rather
    than only at what this process happened to submit. That is the whole
    customer scenario: restart, and the backlog is still there."""
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    spool.enqueue(ENDPOINT, "k", _event("left-over"))

    cfg = FoxyConfig.resolve(api_key="foxy_sk_test", spool_path=path)
    assert dispatch.health(cfg)["pending"] == 1


def test_delivery_health_never_becomes_a_key_on_the_wire(monkeypatch, tmp_path):
    """⚠ THE CONSTRAINT THAT MAKES THIS FIX SAFE.

    ``event_metadata`` is chain material and the backend validates it against a
    strict allowlist; an unknown key there 422s the WHOLE batch, and
    ``_DEGRADE_LADDER`` then strips and latches provenance for 900 seconds in
    response. A health field on the wire would turn an observability fix into an
    evidence outage — worse than the defect it reports. Health is local.
    """
    sent: list[dict] = []

    def _capture(cfg, payload, wait=False):
        sent.append(payload)
        return {"status": "queued", "event_id": payload["event_id"], "client_seq": 1}

    monkeypatch.setattr(dispatch, "submit", _capture)
    foxy = FoxyClient(api_key="foxy_sk_test", desktop_ping=False,
                      spool_path=str(tmp_path / "spool.sqlite3"))

    @foxy.audit(policy="default")
    def ask(prompt: str) -> str:
        return "Paris is the capital of France."

    ask("What is the capital of France?")
    assert sent, "nothing was submitted, so this guard proved nothing"

    health_keys = set(dispatch._DISPATCHER.health())
    assert health_keys, "health() returned nothing to check against"
    for payload in sent:
        blob = json.dumps(payload)
        for key in health_keys:
            assert f'"{key}"' not in blob, (
                f"the health key {key!r} reached the wire — event_metadata is "
                f"allowlisted server-side and an unknown key 422s the batch")


def test_doctor_reports_delivery_health(monkeypatch, capsys, tmp_path):
    """``foxy doctor`` is the readout that already exists; #327's third defect is
    that nothing was ever wired into it."""
    import foxy_audit.cli as cli

    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    spool.enqueue(ENDPOINT, "k", _event("stuck"))
    with spool._connection() as conn:
        conn.execute("UPDATE spool_events SET enqueued_at = ?", (time.time() - 7200,))
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)

    monkeypatch.setattr(cli.requests, "post", lambda *a, **k: _Accepted(k.get("json")))
    monkeypatch.setattr(cli.requests, "get",
                        lambda *a, **k: _DoctorGet({"ok": True, "count": 1}))
    monkeypatch.setattr(cli.udp, "send_ping", lambda *a, **k: True)

    cli.main(["doctor", "--api-key", "foxy_sk_test", "--backend", "https://x"])
    out = capsys.readouterr().out.lower()
    assert "delivery" in out, "doctor says nothing about local delivery"
    assert "1 " in out and ("pending" in out or "undelivered" in out)


def test_a_pending_spool_is_not_a_problem_where_no_worker_was_ever_started(
        monkeypatch, capsys, tmp_path, dispatcher):
    """⚠ RED ON THE NORMAL CASE, which is the same failure as green on a broken
    one and arguably worse — an alarm that always fires is an alarm nobody
    reads.

    ``pending and not alive`` is TRUE in any process that has not submitted an
    event yet, because no worker has had a reason to start. ``foxy doctor`` is
    always exactly such a process, so it printed "no delivery thread is running"
    for ANY non-empty spool — and a non-empty spool is the ordinary state
    between two flushes. Only a completely empty one ever showed green.

    Asserted through the CLI and on the CONDITION rather than on a count: the
    sibling defect survived a whole falsification round because its guard
    checked that doctor mentioned a number, and it did — in a red line.

    ⚠ AND THE MODULE DISPATCHER IS REPLACED, WITHOUT WHICH THIS GUARD PROVES
    NOTHING. ``cli._delivery`` reads ``dispatch._DISPATCHER``, which is shared
    for the whole session — and an earlier test in this file builds a
    ``FoxyClient``, whose ``resume()`` starts a real worker on it that outlives
    that test. With that thread alive, ``not alive`` is False and the defect
    cannot fire: the first version of this guard passed against the UNFIXED code
    for that reason alone. A real ``foxy doctor`` process has no such thread, so
    the fixture supplies one that has never started a worker.
    """
    import foxy_audit.cli as cli

    monkeypatch.setattr(dispatch, "_DISPATCHER", dispatcher())

    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    for n in range(3):
        spool.enqueue(ENDPOINT, "k", _event(f"e{n}"))
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setattr(cli.requests, "post", lambda *a, **k: _Accepted(k.get("json")))
    monkeypatch.setattr(cli.requests, "get",
                        lambda *a, **k: _DoctorGet({"ok": True, "count": 1}))
    monkeypatch.setattr(cli.udp, "send_ping", lambda *a, **k: True)

    cli.main(["doctor", "--api-key", "foxy_sk_test", "--backend", "https://x"])
    out = capsys.readouterr().out.lower()

    assert "3 event(s) pending" in out, "the backlog was not reported at all"
    assert "thread" not in out, (
        "doctor blamed a missing delivery thread in a process that never "
        "needed one — that is every CLI run, against any non-empty spool")

    cfg = FoxyConfig.resolve(api_key="foxy_sk_test", spool_path=path)
    health = dispatch.health(cfg)
    assert health["healthy"] is True, health["problems"]
    assert health["problems"] == []


def test_a_delivery_thread_that_ran_and_stopped_is_still_reported(dispatcher,
                                                                  tmp_path):
    """The other direction, so the fix above is not simply "always green".

    ``_starts`` is the discriminator: zero means no worker has been needed yet,
    above zero with nothing alive means one ran and is gone — the state #157 was
    about, and the only one worth a red line.

    ⚠ THIS ONE DOES NOT FAIL AGAINST THE UNFIXED CODE, AND SAYING SO IS THE
    POINT. The unfixed version reported this state red too — by reporting every
    state red. It is a REGRESSION guard on the half of the behaviour that was
    already correct, not a falsification of the defect; presenting it as the
    latter would be a guard that changes subject. It asserts the condition
    (unhealthy, and the problem names the undelivered events) rather than the
    new wording, so it cannot pass on a message that merely happens to match.
    """
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    spool.enqueue(ENDPOINT, "k", _event("orphan"))

    d = dispatcher()
    d._paths = {path}
    d._starts = 1                     # a worker ran in this process
    d._thread = None                  # and is no longer here

    health = d.health()
    assert health["healthy"] is False
    assert any("undelivered" in problem for problem in health["problems"]), \
        health["problems"]


def test_events_spooled_by_an_older_version_are_not_reported_as_healthy(
        dispatcher, tmp_path):
    """⚠ GREEN WHILE HOLDING UNDELIVERED EVIDENCE OF UNKNOWN AGE, and the
    population it cleared is exactly the one most likely to be in trouble.

    ``MIN(NULLIF(enqueued_at, 0))`` excludes every row written before 1.15.0
    added the column. A spool made entirely of those reported
    ``oldest_pending_age: None``, so the staleness check never ran and health
    returned ``healthy: True, problems: []`` — with a live worker and five
    undelivered events that may have been waiting a month.

    ``None`` is honest on its own: calling an unknown age 0 would say a month-old
    backlog is fresh. Saying nothing at all says the same thing more quietly,
    one layer up. The count has to travel with it.
    """
    path = str(tmp_path / "spool.sqlite3")
    _spool_written_by_1_14_0(path, [f"o{n}" for n in range(5)])
    spool = EventSpool(path)                    # the ALTER runs here

    stats = spool.stats()
    assert stats["pending"] == 5
    assert stats["oldest_pending_age"] is None, \
        "the migration stopped defaulting to 0 — this guard is now testing air"

    d = dispatcher()
    d._paths = {path}
    d._starts = 1
    d._thread = threading.Thread(target=lambda: time.sleep(0.2), daemon=True)
    d._thread.start()                           # a live, working dispatcher
    try:
        health = d.health()
        assert health["pending"] == 5
        # THE BEHAVIOURAL ASSERTION FIRST. Reading a new key before it would
        # make the pre-change failure a KeyError — "the feature is absent",
        # which is true of any unwritten feature and says nothing about the
        # defect. The defect is the VERDICT, so the verdict is what is asserted
        # before anything that could only fail by not existing.
        assert health["healthy"] is False, (
            "five undelivered events of undeterminable age reported as healthy")
        assert any("older than 1.15.0" in problem for problem in health["problems"]), \
            health["problems"]
        assert health["unknown_age"] == 5
    finally:
        d._thread.join(timeout=5)


def test_doctor_says_so_about_events_it_cannot_date(monkeypatch, capsys, tmp_path):
    """sdk/README.md publishes the claim that doctor "says so" about
    unknown-age rows. Nothing did. A README is a published claim, so the
    sentence and the code have to be true together."""
    import foxy_audit.cli as cli

    path = str(tmp_path / "spool.sqlite3")
    _spool_written_by_1_14_0(path, ["a", "b"])
    EventSpool(path)
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setattr(cli.requests, "post", lambda *a, **k: _Accepted(k.get("json")))
    monkeypatch.setattr(cli.requests, "get",
                        lambda *a, **k: _DoctorGet({"ok": True, "count": 1}))
    monkeypatch.setattr(cli.udp, "send_ping", lambda *a, **k: True)

    cli.main(["doctor", "--api-key", "foxy_sk_test", "--backend", "https://x"])
    out = capsys.readouterr().out

    assert "cannot be determined" in out, \
        "doctor reported the backlog and said nothing about being unable to date it"


def test_the_exit_flush_budget_bounds_the_pass_it_is_inside(dispatcher, clock,
                                                            tmp_path):
    """⚠ THE DOCSTRING CLAIMED "a wall-clock budget" AND THERE WAS NONE.

    The deadline was read only BETWEEN passes, and a pass is not a small unit of
    work: one POST per (endpoint, api_key) group per path at up to ten seconds
    each, plus attribution-refusal retries and three ladder rungs. Four spool
    paths and a black-holing backend held interpreter shutdown for 8.1 s against
    a 5 s budget with a one-second stand-in POST — about 81 s in reality, and
    worse than 1.14.0, because this loop guarantees at least two passes where
    that did one.

    Asserted as a COUNT OF REQUESTS against an injected clock, not as elapsed
    wall time: each POST charges ten seconds to the budget without sleeping, so
    the guard measures the decision rather than the machine it ran on.
    """
    paths = []
    for n in range(4):
        path = str(tmp_path / f"s{n}.sqlite3")
        spool = EventSpool(path)
        for i in range(3):
            spool.enqueue(f"https://black-hole-{n}/v1/logs/batch", "k",
                          _event(f"e{n}-{i}"))
        paths.append(path)

    posts = {"n": 0}

    def costly(endpoint, api_key, body):
        posts["n"] += 1
        clock(10.0)                 # what _post's timeout costs, without waiting
        raise RuntimeError("the backend accepted the connection and never answered")

    d = dispatcher()
    d._paths = set(paths)
    d._post = staticmethod(costly)
    d.exit_drain_seconds = 5.0

    # The deadline is checked in TWO places and they stop different work: before
    # each group, which is what stops the requests, and before each path, which
    # is what stops the spool from being opened and queried at all. Counting
    # only requests leaves the second one unguarded — it was, and a mutant that
    # deleted it killed nothing.
    opened = []
    real_spool_for = d._spool_for
    d._spool_for = lambda path: (opened.append(path), real_spool_for(path))[1]

    d.flush()

    assert posts["n"] == 1, (
        f"the 5s budget allowed {posts['n']} ten-second requests — it is checked "
        f"between passes, so it does not bound the pass it is inside")
    assert len(opened) == 1, (
        f"{len(opened)} spool files were opened and queried after the budget had "
        f"already run out")


def test_doctor_reports_WHY_delivery_is_stuck_in_a_process_that_never_delivered(
        monkeypatch, capsys, tmp_path):
    """⚠ THE CONDITIONS THIS READOUT ACTUALLY LIVES IN, and they are not the
    ones a dispatcher-level field is written under.

    ``foxy doctor`` is a FRESH process. Its module dispatcher has never run
    ``_run`` and never POSTed anything, so its in-process delivery error is
    structurally ``None`` there — always, not usually. Sourced from that alone,
    the single most useful line in the readout is dead in the only place it is
    ever printed, and the test above still passes because it asserts on the
    count rather than on the reason.

    The reason an operator needs was persisted by ``spool.retry`` on the row
    itself, and that survives the restart. Which is the entire scenario: the
    process that met the failing backend is gone, and the person asking why is
    running a new one.
    """
    import foxy_audit.cli as cli

    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    spool.enqueue(ENDPOINT, "k", _event("stuck"))
    spool.retry(spool.due(10), "ConnectionError: name or service not known")
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)

    monkeypatch.setattr(cli.requests, "post", lambda *a, **k: _Accepted(k.get("json")))
    monkeypatch.setattr(cli.requests, "get",
                        lambda *a, **k: _DoctorGet({"ok": True, "count": 1}))
    monkeypatch.setattr(cli.udp, "send_ping", lambda *a, **k: True)

    cli.main(["doctor", "--api-key", "foxy_sk_test", "--backend", "https://x"])
    out = capsys.readouterr().out

    assert "ConnectionError" in out, (
        "doctor reported a backlog and not one word about WHY — the reason was "
        "on the row the whole time")


# ── the two secondary defects ───────────────────────────────────────────────

def test_the_exit_flush_drains_more_than_one_batch(dispatcher, monkeypatch, tmp_path):
    """``flush()`` called ``_flush_spool`` ONCE, and ``_flush_spool`` takes at
    most ``batch_size`` rows per path — so a 25-row backlog left 15 rows behind
    at ``atexit``, which is exactly the moment there may be no next process."""
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    for n in range(25):
        spool.enqueue(ENDPOINT, "k", _event(f"e{n}"))

    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post",
                        staticmethod(lambda endpoint, api_key, body: _Accepted(body)))
    d = dispatcher()
    d._paths = {path}
    d.flush()

    assert spool.due(100) == [], \
        "the at-exit flush drained one batch and abandoned the rest"


def test_a_logging_filter_that_raises_cannot_kill_the_delivery_loop(dispatcher,
                                                                    monkeypatch):
    """The two ``log.debug`` calls in ``_run`` ARE the exception handlers, so a
    raise inside one escapes the ``try`` it belongs to and kills the loop that
    was written to survive everything else. Logging swallows a HANDLER's errors
    itself; a filter, an adapter or a custom logger class is not covered, and
    those are what a long-running host process actually installs."""
    from foxy_audit import org_policy
    monkeypatch.setattr(org_policy, "tick", lambda *a, **k: None)

    class _Exploding(logging.Filter):
        def filter(self, record):
            raise RuntimeError("a logging filter that raises")

    d = dispatcher()
    d.flush_interval = 0.01
    calls = {"n": 0}

    def boom(holder=None):
        calls["n"] += 1
        if calls["n"] >= 3:
            d._shutdown = True
        raise RuntimeError("flush exploded")

    d._flush_spool = boom
    exploding = _Exploding()
    previous = dispatch.log.level
    dispatch.log.setLevel(logging.DEBUG)
    dispatch.log.addFilter(exploding)
    try:
        d._run()
    finally:
        dispatch.log.removeFilter(exploding)
        dispatch.log.setLevel(previous)

    assert calls["n"] >= 3, "the loop died inside its own exception handler"


# ── the gate's second round: six defects, every one of them in the readout ──

def test_a_wedged_thread_is_reported_even_while_replacement_is_backing_off(
        dispatcher, clock):
    """The rate-limiter for replacements must not double as a mute button.

    ``_is_wedged`` was one predicate serving two questions. "Should a
    replacement start now?" is about RATE and is allowed to answer "not yet";
    "is the thread stuck?" is about FACT. Sharing them meant the backoff that
    stops a permanent wedge spawning threads also silenced the readout: at the
    cap, a thread 600 seconds stale reported ``wedged: False, healthy: True,
    problems: []`` — the fix for one defect suppressing the report of another.
    """
    d = dispatcher()
    d._paths = set()
    d._starts = 1
    d.wedge_after = 60.0
    d._wedge_backoff = 30                    # at the cap, replacements deferred
    d._thread = threading.Thread(target=lambda: time.sleep(30), daemon=True)
    d._thread.start()
    try:
        d._heartbeat = dispatch._now()
        clock(600)                           # ten minutes without a beat

        # THE PREMISE, STATED ARITHMETICALLY RATHER THAN THROUGH THE NEW METHOD.
        # `_due_for_replacement` does not exist on the version this guard has to
        # falsify against, so asking it here would make the pre-change failure
        # an AttributeError — "the feature is absent", which is true of any
        # unwritten feature and says nothing about the defect. The defect is the
        # VERDICT, so the verdict is asserted before anything that could only
        # fail by not existing.
        stale = dispatch._now() - d._heartbeat
        assert d.wedge_after < stale <= d.wedge_after * d._wedge_backoff, (
            f"the premise is gone: {stale}s is not past wedge_after "
            f"({d.wedge_after}) yet inside the backed-off window")

        health = d.health()
        assert health["wedged"] is True, (
            "a 600s-stale thread reported as not wedged, because replacements "
            "happen to be rate-limited")
        assert health["healthy"] is False
        assert any("no progress" in p for p in health["problems"]), health["problems"]
        assert any("backing off" in p for p in health["problems"]), (
            "the readout promised a replacement the backoff is withholding: "
            + str(health["problems"]))
    finally:
        d._shutdown = True


def test_two_flushers_never_claim_the_same_rows(tmp_path):
    """``due()`` was a plain read, and three separate paths flush one spool
    concurrently: ``submit(wait=True)`` on the caller's thread, ``flush()`` at
    exit beside a worker it only joined for two seconds, and a wedged thread's
    replacement — the wedged one is deliberately never joined.

    Nothing was lost, because the backend deduplicates on ``event_id``. What the
    loser got back was a rejection about an id already used, which
    ``spool.retry`` wrote into ``last_error`` — the line ``foxy doctor`` shows
    as THE reason delivery is failing. A race we caused manufactured the error
    message we then displayed.
    """
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    for n in range(20):
        spool.enqueue(ENDPOINT, "k", _event(f"e{n:02d}"))

    claimed: list[list[str]] = []
    gate = threading.Barrier(2, timeout=15)

    def claim():
        own = EventSpool(path)               # its own connection, as a thread has
        gate.wait()
        claimed.append([row["event_id"] for row in own.due(10)])

    threads = [threading.Thread(target=claim) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=20)

    assert len(claimed) == 2, "a claiming thread did not finish"
    first, second = claimed
    assert set(first) & set(second) == set(), (
        f"both flushers claimed {sorted(set(first) & set(second))} — those "
        f"events go to the backend twice, and the duplicate rejection becomes "
        f"the last_error an operator is shown")


def test_a_second_dispatcher_does_not_resend_what_the_first_has_in_flight(
        dispatcher, tmp_path):
    """The same invariant one layer up, with a POST genuinely open.

    This is the shape a wedge replacement is in: the outgoing thread is inside
    ``_post``, and the replacement flushes the same file.
    """
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    for n in range(6):
        spool.enqueue(ENDPOINT, "k", _event(f"e{n}"))

    posted: list[str] = []
    lock = threading.Lock()
    in_post, release = threading.Event(), threading.Event()

    def holding_post(endpoint, api_key, body):
        with lock:
            posted.extend(event["event_id"] for event in body)
        in_post.set()
        release.wait(20)                     # hold this batch open
        return _Accepted(body)

    outgoing = dispatcher()
    outgoing._paths = {path}
    outgoing._post = staticmethod(holding_post)
    replacement = dispatcher()
    replacement._paths = {path}
    replacement._post = staticmethod(holding_post)

    worker = threading.Thread(target=outgoing._flush_spool, daemon=True)
    worker.start()
    try:
        assert in_post.wait(20), "the first flusher never reached its POST"
        replacement._flush_spool()           # exactly what a replacement does
    finally:
        release.set()
        worker.join(timeout=20)

    duplicates = sorted(e for e in set(posted) if posted.count(e) > 1)
    assert not duplicates, (
        f"{duplicates} was sent again while the first POST was still open")


def test_a_refusal_does_not_pin_the_verdict_red_after_the_spool_drains(
        dispatcher, tmp_path):
    """``_refused_writes`` is a LIFETIME counter, set to 0 in ``__init__`` and
    never reset, so one refusal made ``healthy: False`` for the rest of the
    process — long after the spool had drained and delivery was working again.
    That contradicts this module's own promise to be quiet when nothing is
    wrong, and a permanently red readout is one nobody reads.

    The count must not vanish either: it stays in the dict, and ``foxy doctor``
    prints it on a green run.
    """
    path = str(tmp_path / "spool.sqlite3")
    EventSpool(path)                         # empty: the outage is over

    d = dispatcher()
    d._paths = {path}
    d._refused_writes = 3                    # refused earlier, spool since drained

    health = d.health()
    assert health["pending"] == 0
    assert health["refused_writes"] == 3, "the history was thrown away"
    assert health["healthy"] is True, (
        "a refusal that happened and resolved still marks the process "
        "unhealthy: " + str(health["problems"]))
    assert health["problems"] == []


def test_a_refusal_is_still_a_problem_while_the_spool_is_actually_full(
        dispatcher, tmp_path):
    """The other direction: quiet afterwards must not mean quiet during.

    ⚠ A REGRESSION GUARD, NOT A FALSIFICATION, and saying so is the point. The
    version before this fix also reported this state — it reported EVERY state,
    which is the defect the sibling test covers. So this asserts the CONDITION
    (unhealthy, the full spool named, the count present) in wording-independent
    terms, because a first draft that asserted the new phrasing failed against
    the old code for a reason that had nothing to do with behaviour. That is a
    guard changing subject, and it is the second time this phase.
    """
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path, max_rows=1)
    spool.enqueue(ENDPOINT, "k", _event("a"))

    d = dispatcher()
    d._paths = {path}
    d._spool_settings[path] = {"max_rows": 1}
    d._refused_writes = 2

    health = d.health()
    assert health["healthy"] is False
    assert any("FULL" in p for p in health["problems"]), health["problems"]
    # ⚠ THE COUNT IS ASSERTED AS A FIELD, NOT AS A SUBSTRING OF A SENTENCE. A
    # first attempt looked for the digit inside the problem text and passed
    # against a mutant that had removed it — because the tmp_path embedded in
    # that same sentence happened to contain a "2". A number is a value; asking
    # prose whether it contains one is not a test of anything.
    assert health["refused_writes"] == 2


def test_an_unreadable_default_spool_is_named_by_its_path_not_by_None(
        dispatcher, monkeypatch, tmp_path):
    """``path`` is None for every default-configured client — most of them — so
    the read-failure branch said "the spool at None could not be read", naming
    the sentinel instead of the file, on the one line an operator would act on.
    The success branch was right because ``stats`` reports the RESOLVED path."""
    resolved = str(tmp_path / "home" / "spool.sqlite3")
    monkeypatch.setenv("FOXY_SPOOL_PATH", resolved)
    # The file EXISTS and cannot be read: since #334.12 `health()` reports a
    # path with no file as absent without opening it, so the read-failure
    # branch is only reached for a file that is there.
    (tmp_path / "home").mkdir()
    (tmp_path / "home" / "spool.sqlite3").write_bytes(b"")

    d = dispatcher()
    d._paths = {None}

    def unreadable(path):
        raise OSError("the volume is gone")

    d._spool_for = unreadable
    health = d.health()

    assert health["problems"], "the read failure was not reported at all"
    assert "None" not in health["problems"][0], health["problems"]
    assert resolved in health["problems"][0], health["problems"]


def test_the_first_spool_full_warning_is_not_swallowed_near_boot(dispatcher,
                                                                 clock, caplog):
    """``_last_full_warning = 0.0`` compared against a MONOTONIC clock, and 0.0
    is a real monotonic time: a process starting within the warning interval of
    boot found the gap too small and dropped its first warning entirely. The
    early return does not advance the timestamp either, so nothing
    self-corrected — the operator simply never heard about it.

    The clock is injected, so "30 seconds since boot" is a fact here rather than
    a machine that happens to have booted recently.
    """
    clock.value[0] = 30.0                    # inside the interval, since boot
    d = dispatcher()

    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        d._warn_spool_full(spool_mod.SpoolFull("/tmp/s.sqlite3", 100, 100))

    assert any("is FULL" in record.getMessage() for record in caplog.records), (
        "the first spool-full warning was swallowed, because 0.0 was read as a "
        "previous warning rather than as no previous warning")


def test_the_spool_full_warning_is_still_rate_limited(dispatcher, clock, caplog):
    """Why the gate exists at all: the condition is per-event, so an unguarded
    warning puts a line in the host's log for every audited call for as long as
    the backend is down."""
    clock.value[0] = 30.0
    d = dispatcher()
    full = spool_mod.SpoolFull("/tmp/s.sqlite3", 100, 100)

    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        d._warn_spool_full(full)
        d._warn_spool_full(full)
        d._warn_spool_full(full)
        emitted = sum("is FULL" in r.getMessage() for r in caplog.records)
        assert emitted == 1, f"{emitted} warnings for three refusals in a row"
        clock(dispatch._SPOOL_FULL_WARN_EVERY + 1)
        d._warn_spool_full(full)
        emitted = sum("is FULL" in r.getMessage() for r in caplog.records)
    assert emitted == 2, "the gate never reopens, so a long outage warns once"


# ── 6 · round 4: where two of these fixes MEET ─────────────────────────────
#
# Every finding in this section is an interaction between two features that are
# each correct alone — the lease against the at-exit drain, the wedge backoff
# against its own reset, the exit budget against the retry loops a batch can
# enter. That is the shape the guards above could not see, because each of them
# exercises one feature at a time.


def test_the_at_exit_drain_ships_rows_the_dying_worker_still_holds(
        dispatcher, tmp_path):
    """🔴 THE LEASE DEFEATED THE DRAIN, IN THE ONE SCENARIO IT EXISTS FOR.

    ``flush()`` joins the worker for two seconds and ``_post``'s timeout is
    ten, so "the worker is still inside a healthy POST" is the ORDINARY state
    at exit rather than an unlucky one. Every due row was then still reserved,
    ``_flush_spool`` attempted nothing, and ``flush()`` returned on
    ``attempted == 0``. Measured before the fix: five rows, a healthy backend,
    the drain POSTed 0 and left all five pending.

    Re-sending is the correct answer here and only here: the holder of that
    lease is a daemon thread about to die with the process, and the backend
    deduplicates on ``event_id`` — which is exactly what this did before
    reservations existed.

    The thread is real, and so is the POST it is stuck in. A hand-set
    ``next_attempt_at`` would assert the same predicate against a state no
    running dispatcher is ever in.

    ⚠ THE SPOOL FILENAME BELOW IS LOAD-BEARING, AND IT IS WHY THIS FAILED ONCE
    ON A GITHUB RUNNER AND PASSED ON THE RE-RUN (#336). ``sdk/conftest.py``
    aims ``FOXY_SPOOL_PATH`` at this same ``tmp_path``, so if the two ever
    agree on a name, this guard's "private" spool IS the process-wide default
    one — and every dispatcher in the process with an empty ``_paths`` flushes
    it, through ``_flush_spool``'s ``{None}`` fallback, with the real
    ``requests.post``. Staged deliberately, that foreign flusher claimed rows
    from under this guard, failed against a backend no test is serving, and
    ``spool.retry`` put a 1-2 s backoff on them; the drain then honoured that
    backoff, which is correct and is pinned by the next test down. Rows
    survived in 12 of 26 rounds. The conftest carries the fix and the full
    measurement; ``_spool_dump`` is what makes the next occurrence readable —
    a ``last_error`` naming a connection this dispatcher never opens is the
    signature.
    """
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    for n in range(5):
        spool.enqueue(ENDPOINT, "k", _event(f"e{n}"))

    posted: list[list[str]] = []
    lock = threading.Lock()
    in_post, release = threading.Event(), threading.Event()

    def slow_first_post(endpoint, api_key, body):
        with lock:
            posted.append([event["event_id"] for event in body])
            first = len(posted) == 1
        if first:
            in_post.set()
            release.wait(30)                 # outlasts the two-second join
        return _Accepted(body)

    d = dispatcher()
    d.flush_interval = 0.01
    d._paths = {path}
    d._post = slow_first_post
    try:
        d._ensure_worker()
        assert in_post.wait(20), "the worker never got a POST on the wire"
        assert spool.stats()["due"] == 0, (
            "the premise is gone: the worker is not holding a reservation, so "
            "this is no longer the state flush() meets at exit")

        d.flush()

        left = _spool_dump(path)
        assert len(posted) > 1, (
            f"the at-exit drain sent nothing while the worker held every due "
            f"row — the reservation outlived the only process that could "
            f"honour it.\nPOSTs: {posted}\nrows left: {left}")
        assert spool.stats()["pending"] == 0, (
            f"{spool.stats()['pending']} event(s) survived the at-exit drain; "
            f"for a container scaling down or a CI job there is no next run.\n"
            f"POSTs, in order: {posted}\n"
            f"rows left: {left}\n"
            f"dispatcher delivery errors: {d._delivery_errors!r}")
    finally:
        d._shutdown = True
        release.set()


def test_the_at_exit_drain_still_leaves_a_backing_off_row_alone(
        dispatcher, tmp_path):
    """The other half, and the reason the lease became its own column.

    Ignoring the reservation must not mean ignoring the retry backoff: that
    backoff is what makes the drain STOP against a backend that is down,
    instead of spending the whole budget re-POSTing into it. A single column
    could not express both answers.
    """
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    spool.enqueue(ENDPOINT, "k", _event("failed-often"))
    # ⚠ A ROW THAT HAS FAILED OFTEN, NOT ONCE, AND THAT IS NOT COSMETIC. The
    # first backoff is 1-2 seconds, so a guard built on it asserts that the
    # next few lines run inside a second — a margin, on a loaded machine,
    # which is the flake this file's clock fixture exists to prevent. It went
    # red exactly that way once inside the full suite. `retry_delay` is driven
    # by `attempts`, so eight of them buy a 128-256s backoff and the assertion
    # stops being about scheduling.
    with spool._connection() as conn:
        conn.execute("UPDATE spool_events SET attempts = 8")
    rows = spool.due(10)
    spool.retry(rows, "ConnectionError: backend is down")

    posted = []
    d = dispatcher()
    d._paths = {path}
    d._post = lambda endpoint, api_key, body: posted.append(body) or _Accepted(body)
    try:
        d.flush()
        assert posted == [], (
            "the at-exit drain re-sent a row that is in retry backoff; that is "
            "the loop hammering a backend it has just been told is down")
        assert spool.stats()["pending"] == 1
    finally:
        d._shutdown = True


def test_a_worker_that_makes_progress_clears_the_backoff_it_inherited(
        dispatcher, monkeypatch, clock):
    """⚠ THE RESET WAS GATED BY THE VALUE IT RESETS.

    ``_wedge_backoff = 1`` lived only inside ``_ensure_worker``'s replacement
    branch — and ``_due_for_replacement`` decides whether that branch is
    reached by multiplying ``wedge_after`` BY THAT SAME MULTIPLIER. So a worker
    that ran healthily for an hour and then wedged had to wait out the previous
    outage's penalty, up to an hour at the cap, before anything could lower it.

    Progress is the fact the multiplier is about, so progress is what clears
    it: the running thread does it at its second beat.
    """
    from foxy_audit import org_policy
    monkeypatch.setattr(org_policy, "tick", lambda *a, **k: None)

    d = dispatcher()
    d.flush_interval = 0.001
    d.wedge_after = 60.0
    d._wedge_backoff = dispatch._WEDGE_BACKOFF_MAX     # an earlier outage's
    passes = {"n": 0}
    stuck, release = threading.Event(), threading.Event()

    def work(*args, **kwargs):
        passes["n"] += 1
        if passes["n"] > 3:                  # healthy for a while, then wedges
            stuck.set()
            release.wait(30)
        return 0

    d._flush_spool = work
    try:
        d._ensure_worker()
        assert stuck.wait(5), "the worker never got past its first passes"
        assert d._beats > 1, "the loop did not iterate before blocking"

        assert d._wedge_backoff == 1, (
            f"a thread that completed {passes['n'] - 1} passes still carries a "
            f"x{d._wedge_backoff} penalty earned by an earlier outage")

        clock(90)                            # past wedge_after, once
        assert d._due_for_replacement() is True, (
            "a worker that ran healthily and then wedged is made to wait out "
            "the old multiplier — up to an hour at the cap")
        problems = d.health()["problems"]
        assert any("a replacement starts on the next event" in p
                   for p in problems), problems
        assert not any("stalled before its first pass" in p for p in problems), (
            "the readout blamed a thread that beat thousands of times for "
            "stalling before its first pass: " + str(problems))
    finally:
        d._shutdown = True
        release.set()


def test_a_worker_that_exits_cleanly_does_not_leave_its_successor_penalised(
        dispatcher, monkeypatch, clock):
    """The same root from the other side, seen in an earlier review.

    A thread that STOPS rather than wedging never reaches the replacement
    branch at all — ``_ensure_worker`` only ran it for a thread still alive —
    so nothing on that path ever touched the multiplier and the successor
    inherited an outage it had no part in.
    """
    from foxy_audit import org_policy
    monkeypatch.setattr(org_policy, "tick", lambda *a, **k: None)

    d = dispatcher()
    d.flush_interval = 0.001
    d.wedge_after = 60.0
    d._wedge_backoff = dispatch._WEDGE_BACKOFF_MAX
    ran = threading.Event()

    def work(*args, **kwargs):
        ran.set()
        return 0

    d._flush_spool = work
    try:
        d._ensure_worker()
        assert ran.wait(5), "the worker never ran a pass"
        while d._beats < 2:                  # let it complete one whole pass
            time.sleep(0.01)
        d._shutdown = True
        d._thread.join(timeout=10)
        assert not d._thread.is_alive(), "the worker did not exit cleanly"

        assert d._wedge_backoff == 1, (
            f"a worker that exited cleanly left its successor a x"
            f"{d._wedge_backoff} penalty from an outage that is over")
    finally:
        d._shutdown = True


class _Refuses422:
    """The 422 the ingest validator actually sends, in both of its shapes.

    ``detail`` as a STRING names a system and drives the attribution-refusal
    loop; as a LIST it is a capability refusal and drives the degrade ladder.
    Nothing else reaches either loop — which is why a plain outage measured as
    correctly bounded and was not.
    """

    status_code = 422

    def __init__(self, detail):
        self.text = json.dumps(
            {"detail": detail,
             "msg": "event_metadata contains unsupported fields"})

    def json(self):
        return json.loads(self.text)

    def raise_for_status(self):
        raise RuntimeError("422 Unprocessable Entity")


def test_the_exit_budget_bounds_the_retry_loops_inside_one_batch(
        dispatcher, tmp_path, clock):
    """⚠ "CHECKED BEFORE EACH GROUP" BOUNDED ONE BATCH AND NOT ONE PASS.

    A single group re-POSTs once per refused attribution — as many as it has
    rows — and once per degrade rung, and neither loop looked at the deadline.
    An outage never gets there: a connection error raises and routes straight
    to ``spool.retry``, which is why the budget measured as correct.

    With a real 422 and a one-second stand-in request, the refusal loop ran six
    POSTs against a half-second budget. Counted in REQUESTS rather than in
    seconds, because the clock here is the injected one and the stand-in
    advances it — a duration asserted by ``sleep`` is a duration asserted with
    a margin.
    """
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    for n in range(3):
        spool.enqueue(ENDPOINT, "k", dict(
            _event(f"e{n}"),
            event_metadata={"system_id": f"sys-{n}", "policy_tag_raw": "PHI",
                            "ruleset_version": "1", "ruleset_hash": "h"}))

    posts = []

    def post(endpoint, api_key, body):
        posts.append([event["event_id"] for event in body])
        clock(1.0)                           # one second on the wire
        for event in body:
            spelling = event.get("event_metadata", {}).get("system_id")
            if spelling:                     # the router raises on the FIRST
                return _Refuses422(f"{spelling} is retired")
        return _Refuses422([{"type": "value_error", "msg": "unsupported fields"}])

    d = dispatcher()
    d._paths = {path}
    d._post = post
    try:
        d._flush_spool(deadline=dispatch._now() + 0.5)
        assert len(posts) == 1, (
            f"one batch spent {len(posts)} requests against a 0.5s budget — at "
            f"the real ten-second timeout that is {10 * len(posts)}s of held "
            f"interpreter shutdown, not the 'budget plus one in-flight "
            f"request' the docstring promises")
        assert spool.stats()["pending"] == 3, (
            "leaving on the budget must not cost the batch: the 422 is "
            "unresolved, so every row goes back to the spool")
    finally:
        d._shutdown = True


def test_one_unreadable_spool_does_not_starve_the_others(dispatcher, tmp_path):
    """⚠ DELIVERY DECIDED BY SET-HASH ORDERING.

    The per-path loop had no guard, so one spool that SQLite cannot open — a
    path that is a directory, a file whose permissions changed — raised out of
    the whole pass. Whether the healthy spool ever drained then came down to
    which way ``self._paths`` happened to order them: measured, the bad path
    sorted first and three consecutive passes posted nothing while the good
    spool's rows stayed pending, for the life of the process.

    Both orderings, passed as an ORDERED tuple so the set's hash order is not
    what is under test, and a fresh good spool for each — sharing one would
    leave the second ordering looking at rows the first put into retry backoff,
    which reads as starvation and is not.
    """
    bad = str(tmp_path / "a-directory")
    os.makedirs(bad)

    for label, paths_first in (("bad first", True), ("good first", False)):
        good = str(tmp_path / f"good-{label.split()[0]}.sqlite3")
        spool = EventSpool(good)
        for n in range(3):
            spool.enqueue(ENDPOINT, "k", _event(f"e{n}"))

        posted = []
        d = dispatcher()
        d._post = lambda endpoint, api_key, body: (
            posted.append(len(body)) or _Accepted(body))
        try:
            d._flush_spool(paths=(bad, good) if paths_first else (good, bad))
        finally:
            d._shutdown = True

        assert posted == [3], (
            f"with the unreadable path {label}, the healthy spool's 3 rows "
            f"were not delivered ({posted}) — one bad path ended the pass")
        assert spool.stats()["pending"] == 0, label

        problems = d.health(paths={bad, good})["problems"]
        assert any("could not be read" in p and "a-directory" in p
                   for p in problems), (
            "the readout stopped naming the path the delivery loop skipped: "
            + str(problems))


def test_a_spool_bound_that_is_not_a_number_falls_back_rather_than_raising(
        monkeypatch):
    """⚠ `float()` ACCEPTS "inf" AND "nan", AND THE RANGE CHECK CAUGHT NEITHER.

    ``nan < 0`` is False and ``nan == 0`` is False, so a nan walked past both
    guards; inf passed them honestly. ``FOXY_SPOOL_MAX_ROWS=inf`` then reached
    ``int(inf)`` and killed ``FoxyConfig.resolve`` — and therefore every
    ``FoxyClient(...)`` in the process — with OverflowError, over a telemetry
    variable whose own docstring promises a fallback. ``=nan`` raised
    ValueError. ``1e400`` is inf by a spelling nobody would flag in review.
    """
    for raw in ("inf", "-inf", "nan", "1e400", "Infinity", "NaN"):
        monkeypatch.setenv("FOXY_SPOOL_MAX_ROWS", raw)
        monkeypatch.setenv("FOXY_SPOOL_RECEIPT_TTL", raw)
        cfg = FoxyConfig.resolve(api_key="k")
        assert cfg.spool_max_rows == spool_mod.DEFAULT_MAX_ROWS, raw
        assert cfg.spool_receipt_ttl == spool_mod.DEFAULT_RECEIPT_TTL_SECONDS, raw


def test_a_receipt_ttl_that_is_not_a_number_still_prunes(monkeypatch, tmp_path):
    """The consequence, not just the value.

    A nan TTL resolves quietly and then EVERY comparison against it is False,
    so ``ack`` prunes nothing and receipt growth — the one unbounded thing on
    the fully healthy path — is silently back. Silently is the word that
    matters: ``inf`` at least reads as "never" to whoever typed it.
    """
    monkeypatch.setenv("FOXY_SPOOL_RECEIPT_TTL", "nan")
    cfg = FoxyConfig.resolve(api_key="k")

    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path, receipt_ttl=cfg.spool_receipt_ttl)
    spool.enqueue(ENDPOINT, "k", _event("old"))
    spool.ack(spool.due(10), {"status": "accepted"})
    with spool._connection() as conn:
        conn.execute("UPDATE spool_receipts SET received_at = ?",
                     (time.time() - 30 * 24 * 3600,))

    spool.enqueue(ENDPOINT, "k", _event("new"))
    spool.ack(spool.due(10), {"status": "accepted"})

    assert spool.stats()["receipts"] == 1, (
        "a month-old receipt survived, because the TTL it was compared "
        "against was nan and every comparison with nan is False")


def test_a_fractional_row_cap_caps_at_one_row_rather_than_switching_off(
        monkeypatch, tmp_path):
    """⚠ A CAP UNDER ONE ROW BECAME NO CAP AT ALL — THE EXACT OPPOSITE.

    ``FOXY_SPOOL_MAX_ROWS=0.5`` is positive, finite and legal, so ``_bounded``
    returned it unchanged and ``int()`` truncated it to 0 — which ``EventSpool``
    reads as the cap being OFF. The one variable a customer sets to bound the
    spool as hard as possible switched the bound off, silently, and the file it
    was meant to cap grew without limit. The guards above cover the values that
    FAILED to parse; this is the one that parsed perfectly and inverted.

    Asserted through the SPOOL, not only through the config, because "0" and
    "no cap" are the same integer and only the refusal tells them apart.

    ⚠ AND THE TTL IS ASSERTED NOT TO ROUND, on the same inputs. It is a
    duration, not a count: half a second is a real if aggressive TTL, there is
    no ``int()`` on that path, and the asymmetry is deliberate rather than an
    oversight — so it is pinned here beside the thing it is asymmetric with.
    """
    for raw in ("0.5", "1e-3"):
        monkeypatch.setenv("FOXY_SPOOL_MAX_ROWS", raw)
        monkeypatch.setenv("FOXY_SPOOL_RECEIPT_TTL", raw)
        cfg = FoxyConfig.resolve(api_key="k")

        assert cfg.spool_max_rows == 1, (
            f"FOXY_SPOOL_MAX_ROWS={raw} resolved to {cfg.spool_max_rows}; 0 is "
            f"the spelling of OFF, so truncating a fractional cap to it turns "
            f"the tightest possible bound into no bound at all")
        assert cfg.spool_receipt_ttl == float(raw), (
            f"FOXY_SPOOL_RECEIPT_TTL={raw} was rounded to "
            f"{cfg.spool_receipt_ttl}; it is a duration, not a row count")

        path = str(tmp_path / f"cap-{raw}.sqlite3")
        spool = EventSpool(path, max_rows=cfg.spool_max_rows)
        spool.enqueue(ENDPOINT, "k", _event("first"))
        with pytest.raises(spool_mod.SpoolFull):
            spool.enqueue(ENDPOINT, "k", _event("second"))
        assert spool.stats()["pending"] == 1, (
            f"FOXY_SPOOL_MAX_ROWS={raw} stored a second row, so the cap is not "
            f"in force at all")


# ── 7 · round 5: the lease against the caller waiting on its own row ───────
#
# #333. The same shape as section 6 — two correct features meeting — one layer
# further in: the lease that makes the at-exit drain safe is what stops a
# `submit(wait=True)` caller delivering the very row it is waiting for.
#
# The end-to-end proof is in `test_doctor_end_to_end.py`, in a child process,
# because that is where a real worker's lease and a real caller's wait sit on
# opposite sides of a real POST. What lives here is the DECISION: exactly when
# the wait is allowed to outlast the caller's budget, and by how much.


def _passes_before_timeout(d, spool, monkeypatch, clock, *, lease, alive,
                           timeout=3.0):
    """Run one receipt wait to its TimeoutError, counting passes.

    ⚠ COUNTS PASSES, NOT SECONDS, and drives ``dispatch._now`` rather than
    sleeping — for the reason the ``clock`` fixture exists. Each pass advances
    the injected clock by one virtual second, so "did the wait stop at the
    budget or run on to the lease's expiry" is an exact integer either way
    instead of a margin that a loaded runner can eat.

    ``lease`` is the seconds the row's lease has to run at the START, or None
    for a row nobody holds; it counts down with the clock, exactly as
    ``EventSpool.lease_of`` would report it. ``alive`` is what
    ``_holder_alive`` answers for the holder the row names.

    ``_wait_for_receipt`` directly rather than through ``submit``: the decision
    under test is which of the states earns more time, and going through
    ``submit`` would add a real enqueue, a real worker and the very race the
    end-to-end guard stages deliberately.
    """
    passes = []
    started = dispatch._now()

    def flush(paths=None, deadline=None, ignore_lease=False, holder=None):
        passes.append((paths, deadline, holder))
        clock(1.0)
        return 0

    def lease_of(event_id):
        if lease is None:
            return None
        remaining = lease - (dispatch._now() - started)
        return (remaining, "4242:7") if remaining > 0 else None

    monkeypatch.setattr(d, "_flush_spool", flush)
    monkeypatch.setattr(d, "_holder_alive", lambda holder: alive)
    monkeypatch.setattr(spool, "lease_of", lease_of)
    with pytest.raises(TimeoutError):
        d._wait_for_receipt(spool, {"event_id": "waited-on"}, timeout, None)
    return passes


def test_the_receipt_wait_outlasts_the_budget_only_for_a_row_in_flight(
        dispatcher, monkeypatch, clock, tmp_path):
    """🔴 #333, RE-BOUNDED BY #337 — the extension is the LEASE, and it is
    granted for the row's own holder.

    "Keep waiting while somebody is delivering this row" is two facts, and
    either one alone gives the wrong answer:

      * the LEASE alone would also extend for a row whose holder has died — a
        lease outlives its holder by up to thirty seconds — so a wedged worker
        would buy every waiting caller more silence on top of the budget they
        chose;
      * a LIVE HOLDER alone would extend for a row that is merely backing off
        after a real failure, which is precisely the row a fail-closed caller
        must be told about at the budget. ``retry`` clears the lease when it
        writes the backoff, which is what separates the two.

    The bound past the budget is the lease's own expiry (#337 (a)), not one
    POST timeout: a holder that is delivering refreshes its lease between the
    POSTs of a pass (b), so the wait follows a live pass to its end and stops
    within one lease period of it acking, retrying or dying. Budget 3 virtual
    seconds, one per pass: an honest stop is 3 passes; a lease with 15 s to
    run is 15 — PAST the old bound of budget + POST_TIMEOUT_SECONDS (13), which
    is what tells the lease bound from the one it replaced.
    """
    d = dispatcher()
    spool = EventSpool(str(tmp_path / "spool.sqlite3"))
    budget = 3.0
    honest = 3                              # one pass per virtual second

    assert len(_passes_before_timeout(d, spool, monkeypatch, clock,
                                      lease=None, alive=True,
                                      timeout=budget)) == honest, (
        "a row NOBODY holds bought an extension. Nothing is in flight for it — "
        "it is backed off, or lost its holder — so the caller's own budget is "
        "the honest answer and this delays it for nothing")
    assert len(_passes_before_timeout(d, spool, monkeypatch, clock,
                                      lease=15.0, alive=False,
                                      timeout=budget)) == honest, (
        "a lease held by a holder that is gone or wedged bought an extension. "
        "The lease outlives its holder by up to thirty seconds, so nothing is "
        "coming and the wait is pure delay added to a customer's chosen budget")
    assert 15.0 > budget + dispatch.POST_TIMEOUT_SECONDS, "the lease must outrun the old bound"
    assert len(_passes_before_timeout(d, spool, monkeypatch, clock,
                                      lease=15.0, alive=True,
                                      timeout=budget)) == 15, (
        "a row a LIVE holder has leased did not earn the extension the lease "
        "bounds (or earned an unbounded one). The bound is the lease's own "
        "expiry: the holder refreshes it while delivering, and lets it lapse "
        "when it acks, retries or dies")


def test_the_callers_own_pass_carries_the_callers_deadline(dispatcher, monkeypatch,
                                                            clock, tmp_path):
    """#337 (d) · the caller's ``_flush_spool({path})`` ran with no deadline,
    claiming up to batch_size rows and walking a 422 ladder on the customer's
    request thread for minutes. Every pass now carries the budget's deadline
    and the caller's own holder id."""
    d = dispatcher()
    spool = EventSpool(str(tmp_path / "spool.sqlite3"))
    started = dispatch._now()
    passes = _passes_before_timeout(d, spool, monkeypatch, clock,
                                    lease=None, alive=True, timeout=3.0)
    assert all(deadline == started + 3.0 for _, deadline, _ in passes), passes
    assert all(holder == d._holder() for _, _, holder in passes), passes
    assert d._holder().endswith(":caller")


def test_the_lease_names_its_holder_and_is_refreshed_between_posts(
        dispatcher, monkeypatch, tmp_path):
    """#337 (b) + (c) · one pass can issue 1 + len(batch) + 3 POSTs under one
    lease, and the thirty-second lease was shorter than that worst case. The
    holder now refreshes the lease before every resend — measured here as the
    lease moving between the first POST and the second — and the row names
    that holder, so ``leased_by`` is what a waiter vouches for."""
    d = dispatcher()
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    spool.enqueue("https://ledger.example.test/v1/logs/batch", "k",
                  dict(_event("e1"), event_metadata={"policy_tag_raw": "PCI"}))
    seen = []

    class _ValueRefusal:
        status_code = 422
        ok = False
        text = json.dumps([{"type": "value_error", "loc": ["body", 0],
                            "msg": "Value error, event_metadata contains unsupported "
                                   "fields: policy_tag_raw is not a spelling of policy_tag"}])

        def json(self):
            return json.loads(self.text)

        def raise_for_status(self):
            raise RuntimeError("422")

    def post(endpoint, api_key, body):
        seen.append(spool.lease_of("e1"))
        if len(seen) == 1:
            # The first POST "took a while": the lease is now about to lapse,
            # so a refresh before the resend is visible as a jump back to a
            # full period, and its absence as one second left.
            with spool._connection() as conn:
                conn.execute("UPDATE spool_events SET leased_until = ? WHERE event_id = ?",
                             (time.time() + 1.0, "e1"))
            return _ValueRefusal()
        return _Accepted(body)

    monkeypatch.setattr(d, "_post", post)
    d._flush_path(path)
    assert len(seen) == 2, "the value refusal was not resent"
    first, second = seen
    assert first is not None and second is not None
    assert first[1] == d._holder(d._generation), "the lease does not name its holder"
    assert second[0] > 20.0, f"the lease was not refreshed before the resend ({second[0]:.1f}s left)"
    assert spool.receipt("e1") is not None


def test_the_holder_is_vouched_for_by_identity_not_by_this_dispatchers_thread(
        dispatcher, monkeypatch):
    """#337 (c) · ``_holder_alive`` answers about the holder the row names: this
    process's current, healthy worker; a caller of this process; another
    process that still exists. A superseded generation, a dead pid, and a row
    leased before the column existed are nobody."""
    d = dispatcher()
    monkeypatch.setattr(d, "_healthy_worker", lambda: True)
    d._generation = 7
    me = os.getpid()
    assert d._holder_alive(f"{me}:7") is True
    assert d._holder_alive(f"{me}:6") is False, "a superseded generation vouched"
    assert d._holder_alive(f"{me}:caller") is True
    assert d._holder_alive("") is False, "a pre-#337 row (no holder) vouched"
    assert d._holder_alive("garbage") is False
    monkeypatch.setattr(dispatch, "_pid_alive", lambda pid: pid == 4242)
    assert d._holder_alive("4242:1") is True
    assert d._holder_alive("4243:1") is False, "a dead process vouched"
    monkeypatch.setattr(d, "_healthy_worker", lambda: False)
    assert d._holder_alive(f"{me}:7") is False, "a wedged current thread vouched"


def test_the_two_refusals_are_importable_from_the_package_root():
    """⚠ THE README TELLS A CUSTOMER TO CATCH A TYPE THE PACKAGE DID NOT EXPORT.

    "A refusal is loud, counted, visible in `foxy doctor`, and under
    `audit_required=True` it reaches your code as an `AuditRequiredError`" — so
    the handler that paragraph asks for is ``except AuditRequiredError``, and
    that was a ``NameError`` after ``import foxy_audit``. The reference note
    read "not re-exported", which documents the gap rather than closing it, in
    the one paragraph about failing closed.

    Both are the same kind of thing as ``FoxyPolicyBlocked`` and
    ``FoxyResponseBlocked``, which have always been exported: an exception the
    supported surface raises and a caller is expected to handle. And a caller
    needs BOTH names to tell the two refusals apart — ``SpoolFull`` is "refused,
    never stored", ``AuditRequiredError`` is "stored, no receipt yet" — which is
    the difference between an event that needs re-sending and one that does not.

    Identity, not just presence: a re-export that is a different object would
    make ``except foxy_audit.SpoolFull`` silently miss the ``SpoolFull`` the
    spool actually raises.

    🔴 iris-b1b rework 3 · W4 · and a third, the same gap reopened: the README
    says ``endpoint=`` in code raises ``InsecureEndpointError``, and at
    ``a610c7a`` ``from foxy_audit import InsecureEndpointError`` was an
    ImportError.
    """
    import foxy_audit
    from foxy_audit import AuditRequiredError, InsecureEndpointError, SpoolFull
    from foxy_audit.client import AuditRequiredError as raised_by_the_client
    from foxy_audit.config import InsecureEndpointError as raised_by_the_config
    from foxy_audit.spool import SpoolFull as raised_by_the_spool

    assert AuditRequiredError is raised_by_the_client
    assert InsecureEndpointError is raised_by_the_config
    assert SpoolFull is raised_by_the_spool
    for name in ("AuditRequiredError", "InsecureEndpointError", "SpoolFull"):
        assert name in foxy_audit.__all__, (
            f"{name} is reachable but not in __all__, so `from foxy_audit "
            f"import *` and every doc generator still say it is not part of "
            f"the surface")


def test_a_real_refusal_is_caught_by_the_exported_name(tmp_path):
    """The import is not the claim; catching the real one is.

    A capped spool, a genuine refusal, caught through the package-root name —
    which is the line the README's paragraph actually asks a customer to write.
    """
    from foxy_audit import SpoolFull

    spool = EventSpool(str(tmp_path / "spool.sqlite3"), max_rows=1)
    spool.enqueue(ENDPOINT, "k", _event("first"))
    with pytest.raises(SpoolFull) as caught:
        spool.enqueue(ENDPOINT, "k", _event("second"))
    assert caught.value.cap == 1
    assert spool.stats()["pending"] == 1, (
        "the refused write was stored anyway; evidence is never evicted, and a "
        "refusal that quietly succeeds is neither")


# ── #338 · a dispatcher with no registered path touches no spool ──────────────

@pytest.fixture
def fresh_home(tmp_path, monkeypatch):
    """A home directory nothing has written to, and no FOXY_SPOOL_PATH — so
    `default_path()` resolves INSIDE tmp_path and its creation is observable."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.delenv("FOXY_SPOOL_PATH", raising=False)
    from foxy_audit import spool
    assert str(home) in spool.default_path()
    return home


def test_flush_on_a_dispatcher_that_knows_no_path_creates_no_default_spool(fresh_home):
    """#338 · `_flush_spool` fell through `{None}` -> `default_path()` for an
    empty `_paths`, so `flush()` on a dispatcher that was never handed a path
    created ~/.foxy-audit/spool.sqlite3 in a process that never asked for one
    (reproduced at 8686822: `after flush(): default spool exists -> True`).
    An empty set is a no-op."""
    from foxy_audit import spool
    d = dispatch.AsyncDispatcher()
    assert d._paths == set()
    d.flush()
    assert not (fresh_home / ".foxy-audit").exists(), \
        f"flush() created {spool.default_path()} for a dispatcher with no path"


def test_health_on_a_dispatcher_that_knows_no_path_creates_no_default_spool(fresh_home):
    """#338 · the same fallback in `health()`: reporting on a spool must not
    create it. A dispatcher with no path reports no spools."""
    d = dispatch.AsyncDispatcher()
    health = d.health()
    assert health["spools"] == []
    assert not (fresh_home / ".foxy-audit").exists()


def test_a_default_configured_client_is_still_flushed_through_None(fresh_home):
    """CONTROL. `None` reaches `_paths` through submit/resume, and THAT path
    is flushed as before: removing the fallback must not strand the default
    spool of a client that actually audited. (`flush()`, not `health()`: a
    readout no longer opens a spool, #334.12.)"""
    d = dispatch.AsyncDispatcher()
    d._paths.add(None)                      # exactly what submit()/resume() do
    d.flush()
    assert (fresh_home / ".foxy-audit" / "spool.sqlite3").exists(), (
        "a registered default path is no longer flushed")


# ── #334 · four follow-ups from the 1.15.0 gate, each reproduced first ──────────

def test_a_successful_ack_clears_the_in_process_last_error(dispatcher, monkeypatch, tmp_path):
    """#334.2 · `_last_error` was set on every failure and never unset, and
    `health()` reads it AHEAD of the spool's own (which ack clears), so a
    process that had one outage a week ago reported it as the last delivery
    error for the rest of its life. Reproduced at 8686822: after a clean ack,
    `health last_error -> 'ConnectionError: week-old outage'`. Per path since
    #424: this spool's ack clears this spool's error."""
    d = dispatcher()
    path = str(tmp_path / "spool.sqlite3")
    d._delivery_errors[path] = "ConnectionError: week-old outage"
    spool = EventSpool(path)
    spool.enqueue("https://ledger.example.test/v1/logs/batch", "k", _event("e1"))
    monkeypatch.setattr(d, "_post", lambda endpoint, api_key, body: _Accepted(body))

    assert d._flush_path(path) == 1
    assert spool.receipt("e1") is not None
    assert d.health({path})["last_error"] is None


def test_a_fractional_cap_below_one_row_at_the_code_door_is_one_row(tmp_path):
    """#334.4 residual · config._row_cap already refused to round a cap to
    zero, but the rule lived in config only: `EventSpool(path, max_rows=0.5)`
    still truncated to 0, which means OFF (reproduced at 8686822: `-> 0`)."""
    assert EventSpool(str(tmp_path / "a.sqlite3"), max_rows=0.5).max_rows == 1
    assert EventSpool(str(tmp_path / "b.sqlite3"), max_rows=1e-3).max_rows == 1
    assert EventSpool(str(tmp_path / "c.sqlite3"), max_rows=0).max_rows == 0      # off, on purpose
    assert EventSpool(str(tmp_path / "d.sqlite3"), max_rows=2.4).max_rows == 2    # untouched


def test_attempted_means_posted_not_leased(dispatcher, monkeypatch, tmp_path):
    """#334.8 · `_flush_path` returned `len(rows)` even when the deadline fired
    before the first POST, so a dying process counted rows it had merely
    leased as attempted (reproduced at 8686822: `returned 1 | POSTs made: 0`)."""
    d = dispatcher()
    path = str(tmp_path / "spool.sqlite3")
    EventSpool(path).enqueue("https://ledger.example.test/v1/logs/batch", "k", _event("e2"))
    posts = []
    monkeypatch.setattr(d, "_post", lambda *a: posts.append(a) or _Accepted(a[2]))

    assert d._flush_path(path, deadline=dispatch._now() - 1.0) == 0
    assert posts == []
    # ...and a real pass still reports what it posted.
    assert d._flush_path(path, ignore_lease=True) == 1
    assert len(posts) == 1


def test_health_on_a_path_with_no_file_reports_it_absent_and_creates_nothing(dispatcher, tmp_path):
    """#334.12 · `health()` opened every path through `EventSpool()`, which
    creates the file, chmods it and runs the schema loop — so `foxy doctor` on
    a machine whose application had never audited created a spool it would
    never use (reproduced at 8686822: `created the file -> True`)."""
    d = dispatcher()
    missing = tmp_path / "never" / "spool.sqlite3"
    missing.parent.mkdir()
    health = d.health({str(missing)})

    assert not missing.exists(), "a readout created the spool"
    assert health["spools"] == [{"path": str(missing), "absent": True, "pending": 0}]
    assert health["pending"] == 0 and health["healthy"] is True


def test_a_pass_stopped_by_its_deadline_releases_the_groups_it_never_reached(
        dispatcher, monkeypatch, tmp_path):
    """#337 review · the caller's own pass leases EVERY due row up front and
    POSTs one api-key group at a time; when its deadline fired between groups
    the rows it never reached stayed leased under "<pid>:caller" — a holder
    that is alive as long as the process is — so the waiter extended to the
    lease's expiry with nothing in flight. Reproduced at f55b642: two groups,
    POST 1.6 s, budget 1.0 s -> TimeoutError after 30.0 s. The old bound was
    ~1.6 s; the unreached groups now give their leases back and it is again.
    Real time, because the POST's sleep is what the deadline interrupts; the
    bound asserted is loose (5 s against 30 s), not a margin."""
    d = dispatcher()
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    endpoint = "https://ledger.example.test/v1/logs/batch"
    spool.enqueue(endpoint, "key-A", _event("a1"))
    spool.enqueue(endpoint, "key-B", _event("b1"))
    monkeypatch.setattr(d, "_post", lambda *a: (time.sleep(1.6), _Accepted(a[2]))[1])

    started = time.monotonic()
    with pytest.raises(TimeoutError):
        d._wait_for_receipt(spool, {"event_id": "b1"}, 1.0, path)
    waited = time.monotonic() - started
    assert waited < 5.0, f"the wait ran on for {waited:.1f}s over a lease nothing was in flight for"
    assert spool.lease_of("b1") is None, "the unreached group is still leased"
    assert spool.receipt("a1") is not None, "the group that was reached did land"


def test_a_delivery_thread_stamps_its_own_generation_not_the_current_one(
        dispatcher, monkeypatch):
    """#337 review · `_run` flushed with no holder, so `_flush_path` fell back to
    `self._generation` — the CURRENT one — and a superseded thread mid-pass
    claimed rows as its replacement's identity, which `extend_lease` then
    honoured: the opposite of what leased_by is for. The thread's pass now
    carries its own generation, and a superseded holder cannot extend."""
    d = dispatcher()
    seen = []

    def flush(paths=None, deadline=None, ignore_lease=False, holder=None):
        seen.append(holder)
        d._shutdown = True                   # one iteration is the test
        return 0

    monkeypatch.setattr(d, "_flush_spool", flush)
    d._generation = 3                        # a replacement has started…
    d._run(generation=3)
    assert seen == [d._holder(3)]
    # …and the superseded generation's identity is not the current one's.
    assert d._holder(2) != d._holder(3)
    assert d._holder_alive(d._holder(2)) is False


def test_an_ack_between_the_receipt_read_and_the_lease_read_returns_the_receipt(
        dispatcher, monkeypatch, clock, tmp_path):
    """#337 review 2 · past the budget the loop reads receipt() then lease_of().
    A holder that acks BETWEEN the two reads deletes the row, lease_of()
    answers None ("nobody holds it"), and the loop raised TimeoutError about a
    receipt that was on disk — #333's false AuditRequiredError, re-introduced
    by the lease-bounded exit. One more receipt() look before raising closes
    it. Staged exactly: lease_of acks the row and then answers None, once."""
    d = dispatcher()
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    spool.enqueue("https://ledger.example.test/v1/logs/batch", "k", _event("late"))
    rows = spool.due(10, holder="4242:1")          # somebody is delivering it

    def flush(paths=None, deadline=None, ignore_lease=False, holder=None):
        clock(1.0)
        return 0

    real_lease_of = spool.lease_of

    def ack_then_none(event_id):
        spool.ack(rows, {"status": "accepted"})    # the holder's ack lands here
        return real_lease_of(event_id)             # -> None: the row is gone

    monkeypatch.setattr(d, "_flush_spool", flush)
    monkeypatch.setattr(spool, "lease_of", ack_then_none)
    receipt = d._wait_for_receipt(spool, {"event_id": "late"}, 1.0, path)
    assert receipt["status"] == "accepted"



# ══ iris-b1c · item 13 · a 2xx that is not a JSON object is unreadable ═════

@pytest.mark.parametrize("answer", [[], "ok", 42, {"evaluator": "configured", "ok": True}],
                         ids=["list", "string", "number", "evaluator-not-an-object"])
def test_doctor_reads_a_2xx_that_is_not_a_json_object_as_unreadable(answer, monkeypatch,
                                                                    capsys, tmp_path):
    """`/v1/health` and `/v1/verify` answering 2xx with JSON that is not an
    object — a proxy's `[]` or `"ok"` — made `foxy doctor` die in `.get()` with
    a traceback. Pre-existing, and now an honest "could not be read"."""
    import foxy_audit.cli as cli

    monkeypatch.setenv("FOXY_SPOOL_PATH", str(tmp_path / "empty.sqlite3"))
    monkeypatch.setattr(cli.requests, "post", lambda *a, **k: _Accepted(k.get("json")))
    monkeypatch.setattr(cli.requests, "get", lambda *a, **k: _DoctorGet(answer))
    monkeypatch.setattr(cli.udp, "send_ping", lambda *a, **k: True)

    rc = cli.main(["doctor", "--api-key", "foxy_sk_test", "--backend", "https://x"])
    out = capsys.readouterr().out
    # 0 or 1: the verdict is the module dispatcher's, which is process-wide; the
    # point here is that doctor RETURNED — no traceback — and said why.
    assert rc in (0, 1), out
    assert "Evaluator status could not be read" in out, out
    if not isinstance(answer, dict):
        assert "ledger check could not be read" in out, out



# ══ #424 · the delivery error belongs to its spool path ════════════════════════

def _spool_with_one_row(path: str, key: str, event_id: str) -> EventSpool:
    spool = EventSpool(path)
    spool.enqueue(ENDPOINT, key, _event(event_id))
    return spool


def _a_down_b_up(endpoint, api_key, body):
    """Spool A's backend refuses the connection; every other key's answers 202."""
    if api_key == "key-a":
        raise ConnectionError("spool A's backend is down")
    return _Accepted(body)


def test_424_one_spools_failure_is_not_another_spools_last_error(monkeypatch, tmp_path):
    """#424 · the dispatcher kept ONE `_last_error` for the whole process, so
    `health(cfg_B)` — what `foxy doctor` reads for spool B — printed spool A's
    failure as B's "last delivery error". Through the module dispatcher and the
    module-level `health(cfg)`, the path `foxy doctor` takes. Reproduced at
    5a640ca: B acked, then A's POST failed, and `health(cfg_B)["last_error"]` was
    "ConnectionError: spool A's backend is down"."""
    monkeypatch.setenv("FOXY_BACKEND_URL", "http://127.0.0.1:8000")
    a, b = str(tmp_path / "a.sqlite3"), str(tmp_path / "b.sqlite3")
    _spool_with_one_row(a, "key-a", "evt-a")
    _spool_with_one_row(b, "key-b", "evt-b")
    d = dispatch._DISPATCHER
    # On the CLASS, as every other test here does: patched on the module
    # dispatcher INSTANCE, monkeypatch's undo leaves an instance `_post` behind
    # that shadows every later class-level patch for the rest of the session.
    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post", staticmethod(_a_down_b_up))

    d._flush_path(b)                         # B delivers…
    d._flush_path(a)                         # …then A fails, last

    cfg_a = FoxyConfig.resolve(api_key="key-a", spool_path=a)
    cfg_b = FoxyConfig.resolve(api_key="key-b", spool_path=b)
    assert dispatch.health(cfg_b)["last_error"] is None, dispatch.health(cfg_b)
    assert "spool A's backend is down" in (dispatch.health(cfg_a)["last_error"] or ""), (
        dispatch.health(cfg_a))


def test_424_an_ack_on_another_spool_leaves_this_spools_error_in_place(dispatcher, tmp_path):
    """#424 · a successful ack cleared THE error, whichever spool had it. For a
    spool that cannot be opened — a path that is a directory — the in-process
    record is the only place its reason exists: no row of it can be written, and
    `health()` names only the exception's type in `problems`. So B's next ack
    erased A's reason. Reproduced at 5a640ca: after B's ack,
    `health({A})["last_error"]` was None."""
    d = dispatcher()
    a = tmp_path / "a-directory-not-a-spool"
    a.mkdir()
    b = str(tmp_path / "b.sqlite3")
    _spool_with_one_row(b, "key-b", "evt-b")
    d._post = _a_down_b_up

    d._flush_spool({str(a)})                 # A cannot be opened: recorded in-process only
    d._flush_path(b)                         # B delivers

    readout = d.health({str(a)})
    assert "OperationalError" in (readout["last_error"] or ""), readout
    assert d.health({b})["last_error"] is None, d.health({b})


def test_424_a_pass_that_fails_outside_any_spool_is_the_loops_own_error(dispatcher, tmp_path):
    """#424 · the pass-level catch in `_run` has no path to file its error under,
    and it wrote the same process-wide field, so `health()` for ANY spool printed
    it as that spool's last delivery error. It is the delivery loop's own error:
    reported in `problems`, named as the loop's, never as a spool's — and a pass
    that completes clears it. Reproduced at 5a640ca: `last_error` was the loop's
    RuntimeError, and no problem mentioned the loop."""
    d = dispatcher()
    path = str(tmp_path / "spool.sqlite3")
    _spool_with_one_row(path, "key-b", "evt-b")

    def pass_raises(*a, **k):
        raise RuntimeError("the pass itself broke")

    d._flush_spool = pass_raises
    d._compact = lambda: None
    d._shutdown = True
    d._q.put(None)                           # one iteration of the loop, then it exits
    d._run()

    readout = d.health({path})
    assert readout["last_error"] is None, readout["last_error"]
    loop = [p for p in readout["problems"] if "delivery loop" in p]
    assert loop and "RuntimeError: the pass itself broke" in loop[0], readout["problems"]

    d._flush_spool = lambda *a, **k: 0       # the next pass completes…
    d._q.put(None)
    d._run()
    assert not [p for p in d.health({path})["problems"] if "delivery loop" in p], (
        "a pass that completed left the loop's error standing")


def test_424_a_new_client_for_a_spool_starts_that_spools_readout_fresh(dispatcher, monkeypatch,
                                                                      tmp_path):
    """#424 · the register's other half: reset it on reconfigure. The only
    reconfigure of a path is a new client for it — `FoxyClient.__init__` calls
    `dispatch.resume(cfg)` — so `resume` drops that path's in-process error: the
    previous configuration's failure says nothing about this one. Not in
    `_register`, which also runs on every `submit`: a reset there would erase a
    failure on the next audited call. Another spool's error is left alone.
    Reproduced at 5a640ca: after `resume(cfg_A)`, `health({A})["last_error"]`
    still held an OperationalError."""
    d = dispatcher()
    monkeypatch.setattr(d, "_ensure_worker", lambda: None)   # no thread: this is about the readout
    a = tmp_path / "a-directory-not-a-spool"
    b = tmp_path / "b-directory-not-a-spool"
    a.mkdir()
    b.mkdir()
    d._flush_spool({str(a)})
    d._flush_spool({str(b)})

    d.resume(FoxyConfig.resolve(api_key="foxy_sk_test", spool_path=str(a)))

    assert d.health({str(a)})["last_error"] is None, d.health({str(a)})
    assert "OperationalError" in (d.health({str(b)})["last_error"] or ""), d.health({str(b)})


def _drain_a_spool_whose_backend_is_down(monkeypatch, capsys, tmp_path, held_back: float = 0.0):
    """#424 · `foxy spool drain` over one row whose backend is down: (its exit
    code, what it printed). ``held_back`` holds the dispatcher's first attempt
    back that many seconds, forced, as a loaded machine would (#802).

    L83, U8 (#802): the window is long (30 s) and the row's retry is due past
    it, so the drain ends on its first failed attempt (`cli.py`'s loop breaks
    when the next try would fall outside the window): the test takes about one
    attempt, however long the machine takes to make it. With 0.5 s, as before,
    a machine that took longer than that to start the attempt printed no error."""
    import foxy_audit.cli as cli

    path = str(tmp_path / "drained.sqlite3")
    _spool_with_one_row(path, "foxy_sk_test", "evt-left")
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    monkeypatch.setenv("FOXY_BACKEND_URL", "http://127.0.0.1:8000")

    attempts = []

    def down(endpoint, api_key, body):
        attempts.append(body)
        raise ConnectionError("the drained spool's backend is down")

    monkeypatch.setattr(dispatch.AsyncDispatcher, "_post", staticmethod(down))
    monkeypatch.setattr(spool_mod, "retry_delay", lambda attempts: 3600.0)
    if held_back:
        flush, started = dispatch.AsyncDispatcher._flush_spool, []

        def late(self, *args, **kwargs):
            if not started:
                started.append(True)
                time.sleep(held_back)
            return flush(self, *args, **kwargs)

        monkeypatch.setattr(dispatch.AsyncDispatcher, "_flush_spool", late)
    rc = cli.main(["spool", "drain", "--api-key", "foxy_sk_test", "--seconds", "30"])
    return rc, capsys.readouterr().out, len(attempts)


def test_424_the_drain_prints_the_error_of_the_spool_it_drained(monkeypatch, capsys, tmp_path):
    """#424 · `foxy spool drain` prints the drained spool's own error. It builds a
    fresh dispatcher and registers exactly one path (`cli.py`), so at 5a640ca this
    held by construction and the test could not fail there. It pins the per-path
    read that replaced the process-wide one: reading the wrong key, or the loop's
    error, prints nothing here. L83, U8: in one attempt (added for the
    falsification: a retry inside the window is a second)."""
    rc, out, attempts = _drain_a_spool_whose_backend_is_down(monkeypatch, capsys, tmp_path)
    assert rc == 1 and "delivered 0 of 1" in out, out
    assert "Last error: ConnectionError: the drained spool's backend is down" in out, out
    assert attempts == 1, attempts


def test_424_the_drain_prints_the_error_when_its_first_attempt_is_held_back(monkeypatch, capsys, tmp_path):
    """#802 · L83, U8: the test asks what the drain prints after a failed attempt,
    not how fast the machine is. Red at b81d8ead: with the first attempt held
    back 2 s, the 0.5 s window ends before any attempt, so no error is printed
    (MAIN's battery at 4e8a7502 met this under load). In one attempt."""
    rc, out, attempts = _drain_a_spool_whose_backend_is_down(monkeypatch, capsys, tmp_path, held_back=2.0)
    assert rc == 1 and "delivered 0 of 1" in out, out
    assert "Last error: ConnectionError: the drained spool's backend is down" in out, out
    assert attempts == 1, attempts
