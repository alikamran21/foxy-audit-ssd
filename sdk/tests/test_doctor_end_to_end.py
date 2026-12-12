"""``foxy doctor`` as a customer actually runs it: a real subprocess.

⚠ THIS FILE EXISTS BECAUSE OF A PATTERN, NOT BECAUSE OF ONE BUG. Across three
review rounds of #327 every single defect was in the READOUT and none was in the
mechanism. The heartbeat, the wedge replacement, the spool cap, ``SpoolFull``,
the receipt TTL and the exit-drain bound all survived adversarial testing;
``health()`` and ``foxy doctor`` produced eight wrong answers between them.

The reason is a property of the guards, not of the code. Every one of them
called ``health()`` in-process with hand-set attributes — ``d._starts = 1``,
``d._thread = <stub>`` — so they could construct any state they liked and never
had to reproduce the state a real invocation is actually in. Three defects hid
in exactly that gap:

  * ``pending and not alive`` fired on every CLI run, because a fresh process
    has no worker and the in-process guards always had one;
  * a guard for that fix PASSED against the unfixed code, because an earlier
    test in the file had left a live worker on the shared module dispatcher;
  * ``_doctor`` returned 0 while printing a red section, which no guard noticed
    because none of them looked at the exit code — the thing a healthcheck
    reads and the thing an in-process ``health()`` call does not have.

So these run the installed entry point in a child process against a real local
HTTP server, and assert on the two things a customer and a monitoring system
actually consume: what is printed, and what is exited. Nothing is stubbed inside
the child.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

import foxy_audit
from foxy_audit.spool import EventSpool

ENDPOINT = "http://127.0.0.1:8000/v1/logs/batch"

#: The child needs THIS worktree's source, not whatever an editable install
#: elsewhere on the machine points at. `sdk/conftest.py` does the equivalent for
#: the parent process; a subprocess inherits sys.path from neither.
_SRC = os.path.dirname(os.path.dirname(os.path.abspath(foxy_audit.__file__)))


def _ack(body) -> dict:
    """The backend's acknowledgement (`routers/logs.py`, `ingest_batch`): one receipt per event posted. Since #414
    only a reply whose receipts name an event delivers it."""
    return {"status": "pending", "count": len(body),
            "receipts": [{"event_id": event["event_id"], "status": "accepted"} for event in body]}


class _Backend(BaseHTTPRequestHandler):
    """Enough of the ingest API for doctor to get all the way through.

    A real socket rather than a monkeypatched ``requests``: the child process
    cannot be reached by ``monkeypatch``, and a stub that lives inside the test
    process would put us straight back in the gap this file exists to close.
    """

    def do_POST(self):                                   # noqa: N802 — http.server
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"[]")
        # doctor's own test record carries no event_id; the backend's receipt then names none.
        self._reply(202, _ack([{"event_id": event.get("event_id")} for event in body]))

    def do_GET(self):                                    # noqa: N802 — http.server
        if self.path.startswith("/v1/health"):
            self._reply(200, {"evaluator": {"status": "configured",
                                            "provider": "test", "model": "test"}})
        else:
            self._reply(200, {"ok": True, "count": 1})

    def _reply(self, code, body):
        raw = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):                        # keep pytest output clean
        return


@pytest.fixture
def backend():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Backend)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _doctor(spool_path: str, backend_url: str):
    """Run the real entry point in a child process. Returns (rc, stdout)."""
    env = dict(os.environ)
    env["PYTHONPATH"] = _SRC + os.pathsep + env.get("PYTHONPATH", "")
    env["FOXY_SPOOL_PATH"] = spool_path
    env.pop("FOXY_API_KEY", None)
    done = subprocess.run(
        [sys.executable, "-m", "foxy_audit.cli", "doctor",
         "--api-key", "foxy_sk_test", "--backend", backend_url],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        env=env, timeout=120,
    )
    return done.returncode, done.stdout


def _event(event_id: str) -> dict:
    return {"event_id": event_id, "client_id": "c-test"}


def test_doctor_exits_0_and_says_so_when_delivery_is_healthy(backend, tmp_path):
    """The green path, end to end. Establishes that the red one below is a
    verdict about the spool rather than about the harness."""
    path = str(tmp_path / "spool.sqlite3")
    EventSpool(path)

    rc, out = _doctor(path, backend)

    assert "Local delivery: 0 event(s) pending" in out, out
    assert "All set" in out, out
    assert rc == 0, f"exit {rc}\n{out}"


def test_doctor_exits_1_when_the_backlog_is_stale(backend, tmp_path):
    """⚠ THE ONE THAT ONLY A SUBPROCESS COULD CATCH.

    ``_delivery`` was ``-> None`` and ``_doctor`` returned 0 unconditionally, so
    doctor printed a forty-hour stale backlog in its first section and then "All
    set — your calls are flowing end-to-end" and exited 0. Every other failure
    in that file returns 1. An exit-code healthcheck — the entire reason a CLI
    has an exit code — saw success while delivery was dead.

    No in-process guard could see this: ``health()`` has no exit code, and
    ``cli.main`` was only ever called for its printed output.
    """
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    spool.enqueue(ENDPOINT, "k", _event("stuck"))
    with spool._connection() as conn:
        conn.execute("UPDATE spool_events SET enqueued_at = ?", (time.time() - 40 * 3600,))

    rc, out = _doctor(path, backend)

    assert "delivery is not draining" in out, out
    assert rc == 1, (
        f"doctor exited {rc} while reporting a forty-hour stale backlog; an "
        f"exit-code healthcheck reads that as success\n{out}")
    assert "All set" not in out, (
        "doctor printed its all-clear underneath its own red section:\n" + out)


def test_doctor_exits_1_when_the_spool_holds_events_it_cannot_date(backend, tmp_path):
    """The unknown-age verdict, through the real entry point.

    Built by creating the pre-1.15.0 schema and letting ``_init_db`` migrate it,
    which is what an upgrade does — not by setting the column to 0 by hand.
    """
    path = str(tmp_path / "spool.sqlite3")
    import sqlite3
    conn = sqlite3.connect(path)
    try:
        conn.executescript(
            """
            CREATE TABLE spool_events (
                event_id TEXT PRIMARY KEY, endpoint TEXT NOT NULL,
                api_key TEXT NOT NULL, client_id TEXT NOT NULL,
                client_seq INTEGER NOT NULL, payload TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0,
                next_attempt_at REAL NOT NULL DEFAULT 0, last_error TEXT
            );
            """
        )
        conn.execute(
            "INSERT INTO spool_events(event_id, endpoint, api_key, client_id, "
            "client_seq, payload) VALUES (?, ?, ?, ?, ?, ?)",
            ("legacy", ENDPOINT, "k", "c-test", 1, json.dumps(_event("legacy"))))
        conn.commit()
    finally:
        conn.close()
    EventSpool(path)                                  # the ALTER runs here

    rc, out = _doctor(path, backend)

    assert "cannot be determined" in out, out
    assert rc == 1, f"exit {rc}\n{out}"


def test_doctor_does_not_blame_a_missing_thread_in_a_process_that_never_needed_one(
        backend, tmp_path):
    """A spool with rows in it is the ordinary state between two flushes, and a
    CLI process never starts a delivery thread. Reported red, doctor's alarm
    fires on every run against any non-empty spool — and an alarm that always
    fires is one nobody reads.

    A subprocess is the only honest way to assert this: in-process the shared
    module dispatcher may already carry a live worker left by an earlier test,
    which is exactly how the first version of this guard passed against the
    unfixed code.
    """
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    # #412 · UNDER THE PAIR DOCTOR IS CONFIGURED WITH. The spool no longer
    # stores keys, so a row enqueued under any other `(endpoint, api_key)` is
    # one this process cannot deliver, and doctor rightly reports it red —
    # which is a different verdict from the one this guard is about.
    for n in range(3):
        spool.enqueue(backend + "/v1/logs/batch", "foxy_sk_test", _event(f"e{n}"))

    rc, out = _doctor(path, backend)

    assert "Local delivery: 3 event(s) pending" in out, out
    assert "thread" not in out.lower(), (
        "doctor blamed a delivery thread in a process that never started "
        "one — that is every CLI run:\n" + out)
    assert rc == 0, f"exit {rc}\n{out}"


def test_doctor_reports_a_wedged_thread_it_cannot_see_from_the_cli(backend, tmp_path):
    """⚠ AND THE BOUNDARY OF THIS FILE, STATED RATHER THAN LEFT TO BE FOUND.

    A wedge is in-process state. A CLI run has no delivery thread at all, so no
    subprocess test can exercise wedge detection — that stays in
    ``test_delivery_health.py``, in-process, where it belongs.

    What this asserts is that the absence is not reported as a fault, which is
    the CLI-visible half of the same question: no thread, three pending rows, no
    wedge claim either way.
    """
    path = str(tmp_path / "spool.sqlite3")
    spool = EventSpool(path)
    # #412 · the pair doctor is configured with; see the guard above.
    spool.enqueue(backend + "/v1/logs/batch", "foxy_sk_test", _event("one"))

    rc, out = _doctor(path, backend)

    assert "no progress" not in out, out
    assert rc == 0, f"exit {rc}\n{out}"


# ── the at-exit drain, which no in-process guard can watch ─────────────────

CHILD = """
import os
import sys
import time

from foxy_audit import dispatch
from foxy_audit.config import FoxyConfig

endpoint, spool_path, flag = sys.argv[1], sys.argv[2], sys.argv[3]
cfg = FoxyConfig.resolve(api_key="foxy_sk_test", endpoint=endpoint,
                         spool_path=spool_path)
for n in range(5):
    dispatch.submit(cfg, {"event_id": "e%d" % n, "client_id": "c-test"})

# Wait for the SERVER to say a request is open, rather than sleeping a guess.
deadline = time.time() + 60
while time.time() < deadline and not os.path.exists(flag):
    time.sleep(0.02)
if not os.path.exists(flag):
    print("NO-POST-IN-FLIGHT")
    raise SystemExit(3)
print("WORKER-IS-POSTING")

# Falls off the end here. What runs next is `atexit` -> dispatch.flush(), on a
# process whose delivery thread is still inside a POST — and that is the whole
# subject of this test.
"""


class _Stalls(_Backend):
    '''Answers every POST with 202, but holds the FIRST one open.

    Ten seconds is ``_post``'s timeout and two is what ``flush()`` joins for,
    so a worker still on the wire at exit is the ordinary case. Held on an
    Event rather than a sleep: the child exits while this request is open, and
    a sleep long enough to guarantee that is also a sleep the guard is asserting
    a duration with.
    '''

    #: One entry per request: the ids, and whether this is the one being held.
    posts: list = []
    lock = threading.Lock()
    release = threading.Event()
    flag = ""

    def do_POST(self):                                   # noqa: N802 — http.server
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"[]")
        with _Stalls.lock:
            first = not _Stalls.posts
            _Stalls.posts.append(
                ([event["event_id"] for event in body], "held" if first else "free"))
        if first:
            with open(_Stalls.flag, "w") as handle:
                handle.write("in flight")
            _Stalls.release.wait(60)
        try:
            self._reply(202, _ack(body))
        except OSError:
            pass                             # the child is gone; that is the point


class _Quiet(ThreadingHTTPServer):
    """The held request ends on a socket its client has already closed."""

    def handle_error(self, request, client_address):
        return


@pytest.fixture
def stalling_backend(tmp_path):
    _Stalls.posts = []
    _Stalls.release = threading.Event()
    _Stalls.flag = str(tmp_path / "in-flight.flag")
    server = _Quiet(("127.0.0.1", 0), _Stalls)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        _Stalls.release.set()
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def test_the_at_exit_drain_ships_what_the_delivery_thread_still_holds(
        stalling_backend, tmp_path):
    """🔴 THE PHASE'S HEADLINE BEHAVIOUR, FAILING IN ITS OWN SCENARIO.

    ``due()`` reserves the rows it hands a flusher, and ``flush()`` joins the
    worker for two seconds against a ten-second request timeout. So at exit
    every due row was still reserved by a thread about to die with the process,
    ``_flush_spool`` attempted nothing, and the drain returned satisfied. Five
    events, a healthy backend, and nothing delivered.

    ⚠ AND THIS IS THE CLASS AN IN-PROCESS GUARD CANNOT SEE. What makes the row
    unrecoverable is that the holder of the reservation DIES — interpreter
    shutdown kills the daemon thread mid-POST. In-process, that thread is still
    there afterwards and eventually acks, so the same code looks correct. Only a
    real child process ends.

    The trigger is the server saying a request is open, not a sleep: the child
    waits for a file the handler writes before it starts holding.

    ⚠ THE ASSERTION IS ABOUT THE HELD BATCH, NOT ABOUT ONE REQUEST, and the
    first version of it was wrong in a way worth recording. It required the
    LAST request to carry all five ids, which assumed the worker gets exactly
    one batch away before exit. It does not: `due()` takes whatever is spooled
    at that instant, so the split between "what the worker took" and "what was
    still loose" moves with scheduling. Green alone fifteen times, red inside
    the full suite — the flake this file already warns about, reintroduced by
    a guard that over-specified.

    What is invariant is the thing under test: the batch the backend is HOLDING
    belongs to a thread that will not survive the process, so it must appear
    again in a later request. Which other rows travel with it is not this
    guard's business.
    """
    spool_path = str(tmp_path / "spool.sqlite3")
    child = tmp_path / "exiting_app.py"
    child.write_text(CHILD, encoding="utf-8")

    env = dict(os.environ)
    env["PYTHONPATH"] = _SRC + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop("FOXY_API_KEY", None)
    env.pop("FOXY_SPOOL_PATH", None)
    done = subprocess.run(
        [sys.executable, str(child), stalling_backend, spool_path, _Stalls.flag],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        env=env, timeout=180)

    assert "WORKER-IS-POSTING" in done.stdout, (
        f"the premise never held — no request was open when the child "
        f"exited\nrc={done.returncode}\n{done.stdout}\n{done.stderr}")
    assert done.returncode == 0, f"{done.returncode}\n{done.stderr}"

    pending = EventSpool(spool_path).stats()["pending"]
    assert pending == 0, (
        f"{pending} of 5 event(s) outlived the process. The delivery thread "
        f"holding them died at interpreter shutdown, and the at-exit drain "
        f"that exists for exactly this moment skipped them because that dead "
        f"thread still held their reservation. For a container scaling down "
        f"or a CI job there is no next run.")
    held, _ = _Stalls.posts[0]
    later = {event_id for batch, _ in _Stalls.posts[1:] for event_id in batch}
    assert set(held) <= later, (
        f"the batch the backend is still holding — {sorted(held)} — was never "
        f"sent again. Those are the rows whose reservation belongs to a thread "
        f"that died with the process, so nothing else will ever send them.\n"
        f"{_Stalls.posts}")
    assert {f"e{n}" for n in range(5)} <= later | set(held), _Stalls.posts


# ── #333 · a slow backend is not a missing receipt ─────────────────────────

#: How long the backend holds the one POST under test, and the budget the
#: caller gives it. THE GAP IS THE PREMISE, NOT THE ASSERTION — see the test.
_HOLD_SECONDS = 7.0
_BUDGET_SECONDS = 5.0


class _Slow(_Backend):
    '''Healthy, and slower than the caller's budget. Holds the FIRST POST only.

    Not "broken" in any sense the SDK can see: it answers 202 to everything, in
    order, on every request. It is simply a backend under load — the ordinary
    condition this guard exists for, and the one 1.15.0 reported as a missing
    receipt.
    '''

    #: One entry per request, as the ids it carried.
    posts: list = []
    lock = threading.Lock()
    flag = ""

    def do_POST(self):                                   # noqa: N802 — http.server
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"[]")
        with _Slow.lock:
            first = not _Slow.posts
            _Slow.posts.append([event["event_id"] for event in body])
        if first:
            # The child blocks until it sees this, so the wait under test
            # provably begins with a request already open.
            with open(_Slow.flag, "w") as handle:
                handle.write("in flight")
            threading.Event().wait(_HOLD_SECONDS)
        self._reply(202, _ack(body))


@pytest.fixture
def slow_backend(tmp_path):
    _Slow.posts = []
    _Slow.flag = str(tmp_path / "in-flight.flag")
    server = _Quiet(("127.0.0.1", 0), _Slow)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


WAIT_CHILD = """
import os
import sys
import time

from foxy_audit import dispatch
from foxy_audit.config import FoxyConfig
from foxy_audit.spool import EventSpool

endpoint, spool_path, flag = sys.argv[1], sys.argv[2], sys.argv[3]
cfg = FoxyConfig.resolve(api_key="foxy_sk_test", endpoint=endpoint,
                         spool_path=spool_path, timeout=%(budget)s)
payload = {"event_id": "waited-on", "client_id": "c-test"}

# STAGED THROUGH THE SPOOL'S OWN REPLAY PATH, so which thread holds the row is
# decided rather than raced. `enqueue` returns the existing row untouched for an
# event_id it already has -- that idempotency is what makes `submit`'s re-enqueue
# a replay, and it is documented on `enqueue` itself -- so the worker below
# claims and POSTs this row, and the `submit` further down attaches to the very
# same one. `dispatch._endpoint` rather than a hand-built URL, so the row the
# worker sends and the row `submit` looks for cannot disagree.
EventSpool(spool_path).enqueue(dispatch._endpoint(cfg), cfg.api_key, payload)
dispatch.resume(cfg)

# Wait for the SERVER to say the worker's request is open, rather than sleeping
# a guess. Past this line the row is leased by a live in-process worker that is
# inside a POST -- which is the whole state under test.
deadline = time.time() + 60
while time.time() < deadline and not os.path.exists(flag):
    time.sleep(0.02)
if not os.path.exists(flag):
    print("NO-POST-IN-FLIGHT")
    raise SystemExit(3)
print("WORKER-IS-POSTING")

start = time.time()
try:
    receipt = dispatch.submit(cfg, payload, wait=True)
    print("RECEIPT %%.2f %%r" %% (time.time() - start, receipt))
except TimeoutError as exc:
    print("TIMEOUT %%.2f %%s" %% (time.time() - start, exc))
""" % {"budget": _BUDGET_SECONDS}


def test_a_slow_backend_does_not_raise_a_false_timeout_at_the_budget(
        slow_backend, tmp_path):
    """🔴 #333 — THE FAIL-CLOSED CUSTOMER, TOLD EVIDENCE WAS LOST THAT WAS NOT.

    ``submit(wait=True)`` drives ``_flush_spool`` on the caller's thread, and
    1.15.0 gave the delivery worker a lease on the rows it takes. So the worker
    claims the caller's own row, the caller's every pass finds nothing due for
    the one event it is waiting on, and it polls a receipt only the other thread
    can write. At the budget it raised ``TimeoutError`` about a POST that was
    still open and landed seconds later — and ``client.log_interaction`` turns
    that into ``AuditRequiredError`` for anyone running ``audit_required=True``.
    An evidence alarm, raised by a healthy delivery of the evidence.

    Measured on this harness — 7 s backend, 5 s budget, one event:

        91cc676  TIMEOUT 5.04  ·  TIMEOUT 5.06  ·  TIMEOUT 5.01
        fixed    RECEIPT 7.04  ·  RECEIPT 7.04  ·  RECEIPT 7.03

    which is what 1.14.0 returned before the lease existed, at one POST.

    ⚠ THE SEVEN SECONDS ARE THE PREMISE AND THE PREMISE IS ASSERTED. A duration
    long enough to guarantee an outcome is a margin, and a margin is what makes
    a guard flaky on a loaded runner. Nothing here asserts one: the hold only
    has to outlast the budget for the scenario to BE the scenario, and the child
    does not start its wait until the server has confirmed the request is open.
    What is asserted is a receipt rather than a timeout, and a single POST.

    ⚠ AND THE SINGLE POST IS HALF THE POINT. The wait must not get its answer by
    re-sending: ``ignore_lease`` in this path is 1.14.0's double-send, where two
    flushers POST one row, the backend deduplicates on ``event_id``, and the
    loser writes "id already used" into ``last_error`` — the line ``foxy
    doctor`` then shows an operator as THE reason delivery is failing.

    ⚠ ONLY A CHILD PROCESS PUTS THE LEASE AND THE WAIT ON THE REAL SIDES OF
    THIS. In-process, this file's own dispatcher may already hold a worker from
    an earlier test, and it is the interaction between a fresh worker's lease
    and a caller's wait that broke.
    """
    spool_path = str(tmp_path / "spool.sqlite3")
    child = tmp_path / "waiting_app.py"
    child.write_text(WAIT_CHILD, encoding="utf-8")

    env = dict(os.environ)
    env["PYTHONPATH"] = _SRC + os.pathsep + env.get("PYTHONPATH", "")
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env.pop("FOXY_API_KEY", None)
    env.pop("FOXY_SPOOL_PATH", None)
    done = subprocess.run(
        [sys.executable, "-u", str(child), slow_backend, spool_path, _Slow.flag],
        capture_output=True, text=True, encoding="utf-8", errors="replace",
        env=env, timeout=180)

    assert "WORKER-IS-POSTING" in done.stdout, (
        f"the premise never held — no request was open when the wait "
        f"began\nrc={done.returncode}\n{done.stdout}\n{done.stderr}")
    assert done.returncode == 0, f"{done.returncode}\n{done.stderr}"
    assert "RECEIPT" in done.stdout, (
        f"`submit(wait=True)` raised TimeoutError against a HEALTHY backend "
        f"that was merely slower than the budget. The event was in flight and "
        f"landed; under audit_required=True this reaches the customer as "
        f"AuditRequiredError about evidence that was never at risk.\n"
        f"{done.stdout}\n{done.stderr}")
    assert len(_Slow.posts) == 1, (
        f"the receipt was obtained by re-sending a row another flusher already "
        f"held. That is the double-send the lease exists to close, and the "
        f"loser of it writes the 'id already used' rejection into last_error — "
        f"the line `foxy doctor` shows as THE reason delivery is failing.\n"
        f"{_Slow.posts}")
