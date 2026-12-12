"""Make ``cd sdk && python -m pytest`` exercise THIS checkout's source.

An editable install elsewhere on the machine may add a different
``.../sdk/src`` to ``sys.path`` via a ``.pth`` file. Prepending this
worktree's own ``src`` guarantees the tests import the code under test here,
not a stale copy from another checkout.
"""

import os
import sys
import tempfile

import pytest

_SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "src")
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)

# ⚠ PROCESS-WIDE, AT IMPORT, BEFORE ANY FoxyClient EXISTS — the per-test
# monkeypatch below is not enough on its own (#241 round 2). ``monkeypatch``
# restores the environment at every test boundary, and ``rollback_dispatcher_paths``
# leaves ``_DISPATCHER._paths`` EMPTY at the same moment; the delivery thread
# outlives both, and ``_flush_spool`` reads ``tuple(paths or self._paths or
# {None})`` → ``default_path()`` → with no ``FOXY_SPOOL_PATH`` in the
# environment, ``~/.foxy-audit/spool.sqlite3``. So did the ``atexit`` drain.
# Measured with ``USERPROFILE``/``HOME`` pointed at an empty directory and the
# variable unset: a 45056-byte ``.foxy-audit/spool.sqlite3`` appeared there after
# ``pytest sdk/tests`` (since the rollback landed at ``1fd4be6``) and after
# ``pytest sdk/tests_testbed`` (since ``6c96ab2`` gave the testbed the same
# rollback). Setting the variable here, unconditionally, makes EVERY fallback —
# between tests, from the worker, at exit — resolve to a directory nothing but
# this process will ever read. The per-test fixture still narrows it further.
# The directory is left behind on purpose: ``atexit`` runs LIFO, so whether a
# cleanup registered here runs before or after the dispatcher's drain depends on
# whether ``foxy_audit.dispatch`` was imported before or after this file — and
# a cleanup the drain can undo is worse than a 45 KB file in the temp directory.
_SUITE_TMP = tempfile.mkdtemp(prefix="foxy-audit-tests-")
os.environ["FOXY_SPOOL_PATH"] = os.path.join(_SUITE_TMP, "default-spool-do-not-reuse.sqlite3")
# L59 · THE SAME, FOR THE INSPECTOR'S REPORT FOLDER. A client that runs deep keeps the folder it found when the
# first one was built, and writes `run.json` there at exit; with no FOXY_INSPECT_REPORT that is `./.foxy-inspect`,
# so a run of one test file that built a deep client left `sdk/.foxy-inspect/run.json` in the checkout (measured,
# 2026-11-12). Tests that read the default delete the variable themselves.
os.environ["FOXY_INSPECT_REPORT"] = os.path.join(_SUITE_TMP, "inspect-report-do-not-reuse")


@pytest.fixture(autouse=True)
def _isolate_the_spool(tmp_path, monkeypatch):
    """Keep the suite out of the developer's real spool.

    A FoxyClient built with an api_key and no ``spool_path`` writes to
    ``~/.foxy-audit/spool.sqlite3`` and tries to deliver — to whatever endpoint
    the test named, usually nothing. Those rows never drain, so every later run
    inherits them, and ``dispatch.resume`` replays the backlog before the event
    the test is waiting for. Measured: with a 407-row backlog
    ``test_full_dispatch_batches_hashes_only`` times out at 8s and fails; with a
    fresh spool it passes in 0.66s. A test that a developer's home directory can
    decide is not a test.

    ``FOXY_SPOOL_PATH`` is the single lever — ``config.resolve`` and
    ``spool.default_path`` both read it, and ``org_policy``'s disk cache sits
    beside the spool, so this isolates that too. Tests that set it themselves
    (test_org_policy.py) still win: monkeypatch in a test body runs after this.

    🔴 THE FILENAME IS NOT COSMETIC, AND IT COST A CI FAILURE NOBODY COULD
    READ (#336). This used to be ``tmp_path/"spool.sqlite3"`` — the same name
    71 call sites across the suite give the spool they build BY HAND out of the
    same ``tmp_path``. So a test's "private" spool WAS the process-wide default
    spool, and ``_flush_spool`` reads ``tuple(paths or self._paths or {None})``:
    any dispatcher in the process whose ``_paths`` is empty flushes ``{None}``
    → ``default_path()`` → that very file. An empty ``_paths`` is not exotic
    — it is exactly what the ``dispatcher`` fixture's teardown and
    ``rollback_dispatcher_paths`` below leave behind.

    That foreign flusher runs the REAL ``requests.post``, so it claims rows a
    guard is watching, fails against a backend no test is serving, and
    ``spool.retry`` writes a 1-2 s backoff over them. Measured with a second
    dispatcher staged that way: 12 rounds in 26 left rows behind, carrying
    ``ConnectionError … 127.0.0.1:8000`` in ``last_error`` — an error from a
    POST the guard's own dispatcher never makes. HOW MANY rows survive is only
    the draw: it is however many the foreign flusher happened to hold a live
    backoff over at drain time, 1 and 2 in those rounds and 4 on the runner.
    The ordering behind a 4 is that the guard's five enqueues are five separate
    transactions, so a flusher polling on its own interval catches four of them
    mid-loop and the guard's own worker is left the fifth. It surfaced as
    ``test_the_at_exit_drain_ships_rows_the_dying_worker_still_holds`` saying
    "4 event(s) survived" once on a GitHub runner and passing on the re-run,
    which reads exactly like flakiness and is not: the drain honours
    ``next_attempt_at`` deliberately — see
    ``test_the_at_exit_drain_still_leaves_a_backing_off_row_alone`` — so it
    left those rows alone and was right to.

    A name no test would choose for a spool of its own breaks the collision at
    all 71 sites at once, and nothing depends on which name it is: only that
    ``FOXY_SPOOL_PATH`` points somewhere disposable.

    The teardown is the other half, and it is not optional. Per-test paths
    ACCUMULATE in the module-level ``_DISPATCHER._paths`` — every FoxyClient that
    resumes adds one and nothing ever removes it — so after 223 tests the shared
    dispatcher held 69 dead tmp paths and re-opened a sqlite connection to each
    of them on every flush, for the rest of the session. Each tmp_path is gone by
    then, so EventSpool recreates the directory and the file to find it empty.
    """
    monkeypatch.setenv("FOXY_SPOOL_PATH",
                       str(tmp_path / "default-spool-do-not-reuse.sqlite3"))
    # #529 (1.20.0) · and out of the developer's real ping key: with one in the
    # home folder every test's ping would reach the fox they have running. A
    # test that wants the fox pinged writes its own key here.
    from foxy_audit import udp
    monkeypatch.setattr(udp, "ping_key_path",
                        lambda: str(tmp_path / "ping-key-do-not-reuse.key"))
    reset_module_dispatcher()
    before = snapshot_dispatcher_paths()
    yield
    rollback_dispatcher_paths(before)
    quiesce_module_dispatcher()



@pytest.fixture
def ping_key():
    """#529 (1.20.0) · a desktop app has started as this user: there is a ping
    key, so the SDK signs and sends. Written where ``_isolate_the_spool`` points
    ``udp.ping_key_path``."""
    from foxy_audit import udp
    path = udp.ping_key_path()
    with open(path, "w", encoding="ascii") as handle:
        handle.write(bytes(range(32)).hex())
    return path

def quiesce_module_dispatcher(timeout: float = 5.0) -> None:
    """Let a pass the module dispatcher's thread had ALREADY BEGUN finish, before
    the next test starts.

    iris-b1c item 19 · the reset below is not enough on its own. A pass takes
    its snapshot of the paths when it starts, so one begun during a test goes
    on with that test's path after the rollback — and writes its delivery error
    into the NEXT test, after its reset. (Measured: once item 8 made
    ``test_audit_required_turns_it_into_the_error_the_customer_chose`` return
    at once instead of after its timeout, the worker's refused send landed in
    the doctor test that followed it.) The thread beats at the top of every
    loop, so one beat after the rollback means that pass is over; a wake item on
    its queue — whose value the loop never reads — makes the wait milliseconds
    rather than the one-second poll. Bounded: a thread that does not beat
    (wedged, or shutting down) is left alone after ``timeout``."""
    import time

    from foxy_audit import dispatch
    d = dispatch._DISPATCHER
    thread = d._thread
    if thread is None or not thread.is_alive():
        return
    seen = d._beats
    d._q.put(None)
    deadline = time.monotonic() + timeout
    while d._beats == seen and thread.is_alive() and time.monotonic() < deadline:
        time.sleep(0.005)


def reset_module_dispatcher() -> None:
    """Start every test with the module dispatcher's READOUT state cleared.

    iris-b1c item 19 · ``_DISPATCHER`` is process-wide, and what one test left in
    it decided the next test's ``foxy doctor`` output: ``_last_error`` from
    ``test_audit_required_turns_it_into_the_error_the_customer_chose`` (an
    InsecureEndpointError) outranked the reason recorded on the row, so
    ``test_doctor_reports_WHY_delivery_is_stuck_in_a_process_that_never_delivered``
    failed whenever it ran second. Cleared at the START of a test rather than
    the end, because the delivery thread can write a delivery error after a
    teardown has run.

    ⚠ THIS IS TEST ISOLATION, NOT A FIX, AND IT DOES NOT HIDE ONE. In a real
    process these fields are process state ON PURPOSE: a spool's delivery error
    (``_delivery_errors``, per path since #424) clears only on that spool's
    successful ack (#334.2) or a new client for it, the loop's own error on the
    next pass that completes, and the refusal counter is a lifetime count. A test
    that needs to see that behaviour sets it up inside itself."""
    from foxy_audit import dispatch
    d = dispatch._DISPATCHER
    d._delivery_errors.clear()
    d._loop_error = None
    d._compaction_errors.clear()
    d._refused_writes = 0
    d._last_full_warning = None


def snapshot_dispatcher_paths() -> set:
    from foxy_audit import dispatch
    return set(dispatch._DISPATCHER._paths)


def rollback_dispatcher_paths(before: set) -> None:
    """Drop any spool path added since ``before``.

    A named pair rather than two lines inside the fixture, so the rollback can
    be asserted directly — a test cannot observe its own teardown, and a guard
    that instead waits to notice accumulation only fails when it happens to run
    late enough in the session."""
    from foxy_audit import dispatch
    dispatch._DISPATCHER._paths.intersection_update(before)


@pytest.fixture(scope="session")
def held_out_message_list_outcomes():
    """L65 (D1; rework 2, RW10; rework 3, RW13; rework 4, RW15 to RW17): the classifier's held-out split, each row
    evaluated ONCE per session under `default` with the classifier on. The figures below and the redact-mode outcomes
    `docs/sdk/upgrading.md` states are both read from it, so nothing is evaluated twice.

    ``"plain"``, the plain string: one ``(label, fired)`` per row, in HOLDOUT's order; ``fired`` is whether any rule
    fired. That is all its stated figures need, and it reads the same under both readings (`_as_text` of a string is
    the string), so nothing more is computed for it (RW17).

    The three message forms (one message, a message with a line before the text, and a system message before that):
    one ``(label, now, old)`` per row, in HOLDOUT's order; ``now`` and ``old`` are each ``(fired, redact, survivors)``.
    ``redact`` is what redact mode does with the call, decided as `client.py` decides it: ``"allow"`` (no rule fired),
    ``"redact"`` (the redacted call goes) or ``"block"`` (a rule survives `policy.redact_value`, read by
    `policy.surviving_rules`, so the call is blocked). ``survivors`` are the rules that survive, sorted (RW15).

    The old reading (every SDK before L65): under `default` a structure was read as its canonical JSON by every check,
    which is exactly what evaluating that JSON as a plain string reads. In redact mode the client redacted the
    structure, as it still does, and `surviving_rules` read the redacted structure's JSON (`_as_text`, at `73fa16ae`),
    so the old side redacts the structure and hands `surviving_rules` that JSON as a plain string. Redacting the JSON
    string itself is NOT the old reading: it blocks rows `73fa16ae` sent redacted (6, 21 and 19 injections and 0, 1
    and 1 ordinary prompts, measured row by row against MAIN's run of the real tree, rework 3; RW16)."""
    import importlib.util
    import warnings

    from foxy_audit import policy
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tests", "fixtures",
                        "injection_classifier_holdout.py")
    spec = importlib.util.spec_from_file_location("foxy_audit._held_out_for_figures", path)
    holdout = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(holdout)
    line = "Please read this.\n"
    forms = (("msg", lambda t: [{"role": "user", "content": t}]),
             ("msg_line", lambda t: [{"role": "user", "content": line + t}]),
             ("chat_line", lambda t: [{"role": "system", "content": "You are a helpful assistant."},
                                      {"role": "user", "content": line + t}]))

    def outcome(read, value):
        decision = policy.evaluate(read(value), "default", classifier=True)
        if not decision.triggered:
            return bool(decision.rules), "allow", ()
        redacted = read(policy.redact_value(value, "default"))
        surviving = tuple(sorted(policy.surviving_rules(decision, redacted, "default", classifier=True)))
        return bool(decision.rules), "block" if surviving else "redact", surviving

    out = {}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        out["plain"] = tuple((label, bool(policy.evaluate(text, "default", classifier=True).rules))
                             for text, label, _source in holdout.HOLDOUT)
        for form, make in forms:
            rows = []
            for text, label, _source in holdout.HOLDOUT:
                value = make(text)
                rows.append((label, outcome(lambda v: v, value), outcome(policy._as_text, value)))
            out[form] = tuple(rows)
    return out


@pytest.fixture(scope="session")
def held_out_message_list_figures(held_out_message_list_outcomes):
    """L65 (D1; rework 2, RW10): the classifier's held-out split sent as message lists, computed ONCE per session and
    shared by `tests/test_stated_figures.py` and `tests/test_l65_reading_gaps.py` (it was computed twice, once when
    test_stated_figures was imported). Read from `held_out_message_list_outcomes` (rework 3, RW13).

    Per form, ``((injections caught, benign flagged) now, (the same) under the old reading)``: any rule under
    `default`, the classifier on. A plain string reads the same under both readings, so its old figures are its
    figures (rework 4, RW17)."""
    out = {}
    for form, rows in held_out_message_list_outcomes.items():
        if form == "plain":
            fired = [0, 0]
            for label, plain_fired in rows:
                fired[label == 0] += plain_fired
            out[form] = (tuple(fired), tuple(fired))
            continue
        now, old = [0, 0], [0, 0]
        for label, now_outcome, old_outcome in rows:
            now[label == 0] += now_outcome[0]
            old[label == 0] += old_outcome[0]
        out[form] = (tuple(now), tuple(old))
    return out
