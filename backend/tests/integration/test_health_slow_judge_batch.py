"""#480 (cutover-prep A4) · /health/ready survives a batch of slow judge calls, Qwen's included.

The worker beat once per batch of up to `grading_batch_size` (16) rows, and /health/ready called it stale after
`grading_poll_interval * 5 + max(gemini_timeout, openai_timeout) + 10`, 32 s at the defaults. One row can call every
judge its org routes to, in turn (`routing.uses_*`, the word `all`), and Qwen's grade is bounded at two requests, so
one row alone can spend `gemini_timeout + openai_timeout + 2 * qwen_timeout`: 48 s at the defaults, over the budget
before a second row starts, and a full batch of such rows is 16 of them between two beats. The staff console's health
page had its own budget, `gemini_timeout` alone.

The worker now beats while it grades a batch, not only after it (`worker._grading_pass`), so the longest gap
between two beats is about one row, not one batch, and both readers share one budget (`health.worker_stale_after`)
sized to that row. A dead worker is still caught within that budget: it does not grow with the batch.

Rework 1 (A-R1): a beat inside the batch comes only once `worker._BEAT_EVERY` (5 s) has passed since the pass's
last one, and one always comes when the pass ends, so a fast batch commits one beat, not one per row. A beat that
fails is rolled back and logged, and the batch carries on: a heartbeat never costs a graded row.
"""

from __future__ import annotations

import hashlib
import logging
import threading
import time

import pytest
from sqlalchemy import text

from app import worker as workermod
from app.config import get_settings
from app.db import SessionLocal, engine
from app.schemas import Verdict

CLEAN = Verdict(policy_breach=False, decision="clean", reason="ok", risk_score=1)

#: (gemini_timeout, openai_timeout, qwen_timeout): the defaults, a slow Qwen, and three different values.
TIMEOUTS = {"defaults": (12.0, 12.0, 12.0), "slow-qwen": (12.0, 12.0, 40.0), "all-different": (5.0, 20.0, 30.0)}


def _timeouts(monkeypatch, gemini, openai, qwen) -> None:
    s = get_settings()
    monkeypatch.setattr(s, "gemini_timeout", gemini)
    monkeypatch.setattr(s, "openai_timeout", openai)
    monkeypatch.setattr(s, "qwen_timeout", qwen)


def _one_row_at_every_timeout() -> float:
    """The longest one row can spend in judge calls: every provider in turn, each call at its timeout, Qwen's two."""
    s = get_settings()
    return s.gemini_timeout + s.openai_timeout + 2 * s.qwen_timeout


def _longest_live_silence() -> float:
    """Rework 1 · a live worker's longest gap between beats: up to `_BEAT_EVERY` since its last one, then one such
    row, then the claim (two seconds is generous)."""
    return workermod._BEAT_EVERY + _one_row_at_every_timeout() + 2


def _beat_aged(seconds: float) -> None:
    with engine.begin() as c:
        c.execute(text("UPDATE worker_heartbeat SET beat_at = now() - make_interval(secs => :s) WHERE id = 1"),
                  {"s": seconds})


def _beat():
    with engine.begin() as c:
        return c.execute(text("SELECT beat_at FROM worker_heartbeat WHERE id = 1")).scalar_one_or_none()


# ── the readers ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("timeouts", sorted(TIMEOUTS))
def test_a_beat_one_slow_row_old_is_still_ready(client, monkeypatch, timeouts):
    """The gap a live worker leaves: up to the beat interval, then one row whose every judge call ran to its
    timeout, plus the claim."""
    _timeouts(monkeypatch, *TIMEOUTS[timeouts])
    _beat_aged(_longest_live_silence())

    r = client.get("/health/ready")

    assert r.status_code == 200, r.json()
    assert "STALE" not in r.json()["checks"]["worker"], r.json()


@pytest.mark.parametrize("batch", [1, 16, 1000])
def test_a_dead_worker_is_caught_within_a_row_not_a_batch(client, monkeypatch, batch):
    """Three slow rows' worth of silence is a dead worker, whatever the batch size: a budget sized to a whole batch
    (16 such rows, about 13 minutes at the defaults) would call it alive."""
    monkeypatch.setattr(get_settings(), "grading_batch_size", batch)
    _beat_aged(3 * _one_row_at_every_timeout())

    r = client.get("/health/ready")

    assert r.status_code == 503 and "STALE" in r.json()["checks"]["worker"], r.json()


def test_the_staff_health_page_uses_the_same_budget(client, make_staff, staff_login):
    staff = make_staff(role="viewer")
    console = staff_login(staff["email"], staff["password"])
    _beat_aged(_longest_live_silence())
    alive = console.get("/admin/v1/health").json()["worker"]
    _beat_aged(3 * _one_row_at_every_timeout())
    dead = console.get("/admin/v1/health").json()["worker"]

    assert alive["status"] == "ok", alive
    assert dead["status"] == "stale", dead
    assert alive["stale_after_seconds"] >= _one_row_at_every_timeout(), alive


# ── the worker ────────────────────────────────────────────────────────────────


def _h(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _ingest(client, org, n: int) -> None:
    body = [{"prompt_hash": _h(f"p-{i}"), "response_hash": _h(f"r-{i}"), "token_count": 42, "policy_tag": "chat"}
            for i in range(n)]
    assert client.post("/v1/logs/batch", headers=org["auth"], json=body).status_code == 202


def _quiet(monkeypatch) -> None:
    """No judge call and nothing queued: the judge answers CLEAN, and the notices and webhooks are dropped."""
    monkeypatch.setattr(workermod, "_judge_verdict", lambda *a, **k: CLEAN)
    for mod, name in ((workermod.org_notifications, "enqueue_breach_notice"),
                      (workermod.user_notifications, "enqueue_breach_alert"),
                      (workermod.webhook_delivery, "enqueue_grading")):
        monkeypatch.setattr(mod, name, lambda *a, **k: True)


def _one_pass(breaker=None) -> list:
    s = get_settings()
    db = SessionLocal()
    try:
        return workermod._grading_pass(db, s, breaker or workermod.CircuitBreaker(s.grading_breaker_threshold,
                                                                                  s.grading_breaker_cooldown))
    finally:
        db.close()


def _statuses() -> list:
    with engine.begin() as c:
        return sorted(r[0] for r in c.execute(text("SELECT grading_status FROM audit_logs")))


def _beats_seen_by_each_row(monkeypatch, fail_first: bool = False, takes: float = 0.0) -> list:
    """The heartbeat each row finds as its grading starts. `fail_first`: the first row's grade raises. `takes`: each
    row's grade takes that many seconds (a slow judge, scaled down)."""
    real = workermod._grade_one
    seen: list = []

    def watched(db, row):
        seen.append(_beat())
        time.sleep(takes)
        if fail_first and len(seen) == 1:
            raise RuntimeError("a grade that fails")
        return real(db, row)
    monkeypatch.setattr(workermod, "_grade_one", watched)
    return seen


def _beats_committed(monkeypatch) -> list:
    """Every beat the pass makes, in order."""
    real = workermod._beat
    calls: list = []

    def counted(db):
        calls.append(1)
        return real(db)
    monkeypatch.setattr(workermod, "_beat", counted)
    return calls


def test_a_slow_batch_beats_while_it_is_graded(client, make_org, monkeypatch):
    """The #480 guarantee, scaled down: rows slower than the beat interval each find a beat from the row before."""
    _ingest(client, make_org(access="demo"), 3)
    _quiet(monkeypatch)
    monkeypatch.setattr(workermod, "_BEAT_EVERY", 0.05)
    seen = _beats_seen_by_each_row(monkeypatch, takes=0.1)

    assert len(_one_pass()) == 3
    assert seen[0] is None, "the heartbeat was not reset before the pass"
    assert seen[1] is not None, "the second row started with no beat since the first: one beat per batch"
    assert seen[2] is not None and seen[2] > seen[1], seen
    assert _beat() > seen[2], "the pass did not beat as it ended"


def test_a_failed_row_counts_toward_the_next_beat(client, make_org, monkeypatch):
    _ingest(client, make_org(access="demo"), 2)
    _quiet(monkeypatch)
    monkeypatch.setattr(workermod, "_BEAT_EVERY", 0.0)
    seen = _beats_seen_by_each_row(monkeypatch, fail_first=True)

    assert len(_one_pass()) == 2
    assert seen[0] is None and seen[1] is not None, seen


def test_a_fast_batch_commits_at_most_two_beats(client, make_org, monkeypatch):
    """A-R1 · sixteen rows graded in milliseconds made sixteen commits on the heartbeat; now the pass's last one, and
    at most one more. The interval is the shipped one: none of these rows comes near it."""
    _ingest(client, make_org(access="demo"), 6)
    _quiet(monkeypatch)
    beats = _beats_committed(monkeypatch)

    assert len(_one_pass()) == 6
    assert 1 <= len(beats) <= 2, f"{len(beats)} beats for a batch of 6 fast rows"
    assert _beat() is not None, "the pass did not beat as it ended"


def test_a_beat_that_fails_costs_no_row(client, make_org, monkeypatch, caplog):
    """A-R1 · every beat fails (a real database error: the statement cannot be run), from the one after the first
    row on. Every row of the batch is still graded, the pass returns normally and reaches the breaker, and the
    failure is logged."""
    _ingest(client, make_org(access="demo"), 3)
    _quiet(monkeypatch)
    monkeypatch.setattr(workermod, "_BEAT_EVERY", 0.0)
    monkeypatch.setattr(workermod, "_BEAT_SQL",
                        text("UPDATE worker_heartbeat SET beat_at = 1, paused_reason = :reason WHERE id = 1"))
    breaker = workermod.CircuitBreaker(3, 60.0)
    breaker.failures = 1

    with caplog.at_level(logging.WARNING, logger="foxy.worker"):
        assert len(_one_pass(breaker)) == 3

    assert _statuses() == ["graded"] * 3, "a failed beat cost a row its grade"
    assert breaker.failures == 0, "the pass never reached the breaker"
    assert _beat() is None, "a beat was written although every beat failed"
    assert any("heartbeat" in r.getMessage() for r in caplog.records), [r.getMessage() for r in caplog.records]


def test_an_idle_pass_still_beats(client, make_org, monkeypatch):
    make_org()
    _quiet(monkeypatch)

    assert _one_pass() == []
    assert _beat() is not None, "an idle worker looks dead"


# -- rework 2 A2-R2 · a worker that waits on purpose still beats ----------------------------------------------


def _paused_reason():
    with engine.begin() as c:
        return c.execute(text("SELECT paused_reason FROM worker_heartbeat WHERE id = 1")).scalar_one_or_none()


def _run_the_loop(monkeypatch, *, threshold: int, cooldown: float, backoff: float, seconds: float, probe) -> None:
    """The real grading loop (`worker._grading_loop`) in a thread, scaled down: its passes are stubs, the first a
    batch whose every row raised (the breaker counts a failure), the rest finding nothing. `probe` runs midway,
    while the worker waits on purpose; then the loop is stopped."""
    s = get_settings()
    monkeypatch.setattr(s, "grading_poll_interval", 0.05)
    monkeypatch.setattr(s, "grading_breaker_threshold", threshold)
    monkeypatch.setattr(s, "grading_breaker_cooldown", cooldown)
    monkeypatch.setattr(workermod, "backoff_delay", lambda *_a: backoff)
    monkeypatch.setattr(workermod, "_BEAT_EVERY", 0.1)
    passes: list = []

    def stub_pass(db, s_, breaker):
        passes.append(1)
        if len(passes) == 1:
            breaker.on_failure(time.monotonic())     # the breaker's clock, as the real pass uses (#483)
            return ["a row whose grade raised"]
        return []
    monkeypatch.setattr(workermod, "_grading_pass", stub_pass)
    _beat_aged(600)                       # the last beat is long gone: only a beat while waiting can save it
    stopping = {"flag": False}
    loop = threading.Thread(target=workermod._grading_loop, args=(stopping, s), daemon=True)
    loop.start()
    try:
        time.sleep(seconds)
        assert len(passes) == 1, f"the worker ran {len(passes)} passes; it was meant to be waiting"
        probe()
    finally:
        stopping["flag"] = True
        loop.join(10)
    assert not loop.is_alive(), "the loop did not stop"


def test_a_worker_waiting_out_an_open_breaker_is_not_stale(client, monkeypatch):
    """A2-R2 · the breaker opens on a failing batch and the worker waits out its cooldown, by design. It beats
    while it waits, so /health/ready reads it ready, and the paused reason says why it waits."""
    def probe():
        r = client.get("/health/ready")
        assert r.status_code == 200 and "STALE" not in r.json()["checks"]["worker"], r.json()
        assert "circuit breaker" in (_paused_reason() or ""), _paused_reason()
    _run_the_loop(monkeypatch, threshold=1, cooldown=30.0, backoff=0.05, seconds=0.6, probe=probe)


def test_a_worker_in_its_back_off_is_not_stale(client, monkeypatch):
    """A2-R2 · a failing batch short of the threshold: the loop backs off (up to `grading_max_backoff`), and beats
    while it does."""
    def probe():
        r = client.get("/health/ready")
        assert r.status_code == 200 and "STALE" not in r.json()["checks"]["worker"], r.json()
        assert "failing batch" in (_paused_reason() or ""), _paused_reason()
    _run_the_loop(monkeypatch, threshold=5, cooldown=30.0, backoff=30.0, seconds=0.6, probe=probe)


def test_the_next_pass_clears_the_paused_reason(client, make_org, monkeypatch):
    """A pass that grades beats with no reason: the staff page stops saying the worker waits once it does not."""
    make_org()
    _quiet(monkeypatch)
    with engine.begin() as c:
        c.execute(text("UPDATE worker_heartbeat SET paused_reason = 'grading waiting' WHERE id = 1"))
    assert _one_pass() == []
    assert _paused_reason() is None


# -- rework 3 · one beat per interval across waits (A3-R3); the reasons' words (A3-R4) ---------------------------


class _Clock:
    """A clock for the worker module alone (`workermod.time` is replaced, not the `time` module): `sleep` moves it
    on, and nothing really waits, so a 300-second cooldown runs in a moment."""

    def __init__(self, start: float):
        self.t = start

    def monotonic(self) -> float:
        return self.t

    def time(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += seconds


def _utc(ts: float) -> str:
    from datetime import datetime, timezone
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%H:%M:%S")


def _beats_on(monkeypatch, clock) -> list:
    """Every beat the worker writes, as (clock time, reason); the real beat still runs."""
    real = workermod._beat
    beats: list = []

    def recorded(db, reason=None):
        beats.append((clock.t, reason))
        return real(db, reason)
    monkeypatch.setattr(workermod, "_beat", recorded)
    return beats


def _loop_with_an_open_breaker(monkeypatch, *, cooldown: float, threshold: int = 1, backoff: float = 2.0):
    """The real loop on the fake clock, at a 2 s poll: the first pass is a batch whose every row raised, the second
    (once the breaker lets one through) ends the loop. Returns (clock, beats, the clock at each pass)."""
    clock = _Clock(1_000_000.0)
    monkeypatch.setattr(workermod, "time", clock)
    monkeypatch.setattr(workermod, "_last_beat_at", float("-inf"), raising=False)
    s = get_settings()
    monkeypatch.setattr(s, "grading_poll_interval", 2.0)
    monkeypatch.setattr(s, "grading_breaker_threshold", threshold)
    monkeypatch.setattr(s, "grading_breaker_cooldown", cooldown)
    monkeypatch.setattr(workermod, "backoff_delay", lambda *_a: backoff)
    beats = _beats_on(monkeypatch, clock)
    stopping = {"flag": False}
    passes: list = []

    def stub_pass(db, s_, breaker):
        passes.append(clock.t)
        if len(passes) == 1:
            breaker.on_failure(clock.time())
            return ["a row whose grade raised"]
        stopping["flag"] = True
        return []
    monkeypatch.setattr(workermod, "_grading_pass", stub_pass)
    workermod._grading_loop(stopping, s)
    return clock, beats, passes


def test_a_300_second_cooldown_at_a_2_second_poll_beats_about_60_times(monkeypatch):
    """A3-R3 · the loop waits out the cooldown in one wait (A4-R3), beating at most once per `_BEAT_EVERY` (5 s): about
    60 beats. When it waited 2 s at a time, a beat as each wait began and another as it ended was about 300."""
    clock, beats, passes = _loop_with_an_open_breaker(monkeypatch, cooldown=300.0)
    assert 300 <= passes[1] - passes[0] <= 310, passes
    assert 55 <= len(beats) <= 65, f"{len(beats)} beats in a {passes[1] - passes[0]:.0f} s cooldown"
    gaps = [b[0] - a[0] for a, b in zip(beats, beats[1:])]
    assert min(gaps) >= workermod._BEAT_EVERY, min(gaps)


def test_a_wait_beats_only_once_the_interval_has_passed_and_not_as_it_ends(monkeypatch):
    """A3-R3 · a 6-second wait right after a beat: one beat, when 5 s have passed since that beat, and none as the
    wait runs out."""
    clock = _Clock(2_000_000.0)
    monkeypatch.setattr(workermod, "time", clock)
    monkeypatch.setattr(workermod, "_last_beat_at", clock.t - 1.0, raising=False)
    beats = _beats_on(monkeypatch, clock)

    workermod._wait_beating({"flag": False}, 6.0, workermod.PAUSED_REASON_PREFIXES["slowed"] + "a test wait")

    assert [t - 2_000_000.0 for t, _ in beats] == [4.0], beats


def test_the_open_breakers_reason_reads_right_for_one_batch_and_names_a_clock_time(monkeypatch):
    """A3-R4 · "after 1 failing batch", and the time it tries again as a UTC clock time, which stays true however
    often the beat repeats it."""
    clock, beats, passes = _loop_with_an_open_breaker(monkeypatch, cooldown=60.0)
    waiting = [r for _, r in beats if r and r.startswith(workermod.PAUSED_REASON_PREFIXES["waiting"])]
    assert waiting, beats
    assert all("after 1 failing batch in a row" in r and "batches" not in r for r in waiting), waiting
    assert {r.rsplit("at ", 1)[1] for r in waiting} == {_utc(passes[0] + 60.0) + " UTC"}, waiting


def test_the_back_offs_reason_reads_right_for_one_batch_and_names_a_clock_time(monkeypatch):
    clock, beats, passes = _loop_with_an_open_breaker(monkeypatch, cooldown=60.0, threshold=5, backoff=12.0)
    slowed = [r for _, r in beats if r and r.startswith(workermod.PAUSED_REASON_PREFIXES["slowed"])]
    assert slowed, beats
    assert all(r.endswith(f"1 failing batch in a row; the next try is at {_utc(passes[0] + 12.0)} UTC")
               for r in slowed), slowed


# -- rework 3 A3-R2 · the staff health API names the kind of pause, from the prefix the worker writes -------------


@pytest.mark.parametrize("reason, kind", [
    (None, None),
    ("grading slowed: 1 failing batch in a row; the next try is at 14:03:20 UTC", "slowed"),
    ("grading waiting: the circuit breaker opened after 3 failing batches in a row; it tries again at 14:03:20 UTC",
     "waiting"),
    ("grading paused: the login role 'foxy' cannot take db_app_role 'foxy_app' (ProgrammingError)", "paused"),
    ("something no worker of this version writes", "paused"),
], ids=["grading", "slowed", "waiting", "paused", "unknown"])
def test_the_staff_health_api_names_the_kind_of_pause(client, make_staff, staff_login, reason, kind):
    """The page reads `worker.paused_kind`, never the sentence. An unknown reason reads as the cautious one."""
    with engine.begin() as c:
        c.execute(text("UPDATE worker_heartbeat SET beat_at = now(), paused_reason = :r WHERE id = 1"), {"r": reason})
    staff = make_staff(role="viewer")
    worker = staff_login(staff["email"], staff["password"]).get("/admin/v1/health").json()["worker"]
    assert worker["paused_kind"] == kind and worker["paused_reason"] == reason, worker


# -- rework 4 · one beat clock (A4-R1); the wait keeps its promises (A4-R2); the right state after the breaker opens
# (A4-R3) ----------------------------------------------------------------------------------------------------------


def test_the_pass_counts_its_beat_from_the_last_beat_not_its_own_start(client, make_org, monkeypatch):
    """A4-R1 · one beat clock. The last beat was 4.9 s before the pass starts (a wait ended there with no beat due),
    so the pass beats after its first row that ends past that beat plus `_BEAT_EVERY`, never after five fresh seconds
    of its own."""
    _ingest(client, make_org(access="demo"), 3)
    _quiet(monkeypatch)
    clock = _Clock(3_000_000.0)
    monkeypatch.setattr(workermod, "time", clock)
    monkeypatch.setattr(workermod, "_last_beat_at", clock.t - 4.9)
    beats = _beats_on(monkeypatch, clock)
    real = workermod._grade_one

    def slow(db, row):
        clock.t += 0.2                     # each row takes 0.2 s
        return real(db, row)
    monkeypatch.setattr(workermod, "_grade_one", slow)

    assert len(_one_pass()) == 3
    times = [round(t - 3_000_000.0, 6) for t, _ in beats]
    assert times == [0.2, 0.6], f"beats at {times}: the pass ran its own five-second clock"


def test_a_slow_beat_counts_against_the_wait(monkeypatch):
    """A4-R2 · a beat that takes 3 s (a database reconnect) inside a 4 s wait: the wait still ends at 4 s, not 4 s
    after the beat, so the time its reason states holds."""
    clock = _Clock(4_000_000.0)
    monkeypatch.setattr(workermod, "time", clock)
    monkeypatch.setattr(workermod, "_last_beat_at", float("-inf"))
    real = workermod._beat

    def slow_beat(db, reason=None):
        real(db, reason)
        clock.t += 3.0
    monkeypatch.setattr(workermod, "_beat", slow_beat)

    workermod._wait_beating({"flag": False}, 4.0, workermod.PAUSED_REASON_PREFIXES["slowed"] + "a test wait")

    assert clock.t - 4_000_000.0 == 4.0


@pytest.mark.parametrize("since, expected", [(None, 1), (1.0, 0)], ids=["a-beat-due", "none-due"])
def test_a_zero_length_wait_still_beats_when_one_is_due(monkeypatch, since, expected):
    """A4-R2 · GRADING_POLL_INTERVAL=0 makes every open-breaker wait zero seconds long. A due beat is checked before
    the wait's end, so such a worker still beats; at most one per `_BEAT_EVERY` still holds."""
    clock = _Clock(5_000_000.0)
    monkeypatch.setattr(workermod, "time", clock)
    monkeypatch.setattr(workermod, "_last_beat_at", float("-inf") if since is None else clock.t - since)
    beats = _beats_on(monkeypatch, clock)

    workermod._wait_beating({"flag": False}, 0.0, workermod.PAUSED_REASON_PREFIXES["waiting"] + "a test wait")

    assert len(beats) == expected, beats


@pytest.mark.parametrize("ts", [1e20, float("inf"), float("nan"), -1e20])
def test_a_time_the_clock_cannot_show_still_makes_a_reason(ts):
    """A4-R2 · a huge cooldown or back-off setting must not raise out of the grading loop."""
    text_ = workermod._utc_clock(ts)
    assert isinstance(text_, str) and text_, text_


class _StoppingClock(_Clock):
    """A fake clock that sets `stopping` once `limit` simulated seconds have passed."""

    def __init__(self, start: float, limit: float, stopping: dict):
        super().__init__(start)
        self.end, self.stopping = start + limit, stopping

    def sleep(self, seconds: float) -> None:
        super().sleep(seconds)
        if self.t >= self.end:
            self.stopping["flag"] = True


def test_a_cooldown_too_long_to_show_does_not_end_the_loop(monkeypatch):
    stopping = {"flag": False}
    clock = _StoppingClock(6_000_000.0, 30.0, stopping)
    monkeypatch.setattr(workermod, "time", clock)
    monkeypatch.setattr(workermod, "_last_beat_at", float("-inf"))
    s = get_settings()
    monkeypatch.setattr(s, "grading_breaker_threshold", 1)
    monkeypatch.setattr(s, "grading_breaker_cooldown", 1e20)
    beats = _beats_on(monkeypatch, clock)

    def stub_pass(db, s_, breaker):
        breaker.on_failure(clock.time())
        return ["a row whose grade raised"]
    monkeypatch.setattr(workermod, "_grading_pass", stub_pass)

    workermod._grading_loop(stopping, s)     # returns when the clock stops it, not by raising

    assert len(beats) >= 5 and all(r and r.startswith(workermod.PAUSED_REASON_PREFIXES["waiting"]) for _, r in beats)


def _loop_on_clock(monkeypatch, outcomes: list, *, backoff=None):
    """The real loop on the fake clock with the shipped breaker settings (threshold 3, cooldown 60 s, 2 s poll). Each
    pass beats as a real pass ends, then fails its batch ("fail") or grades it ("ok"); after the outcomes run out the
    loop stops. Returns (beats as (time, reason), the clock at each pass)."""
    clock = _Clock(7_000_000.0)
    monkeypatch.setattr(workermod, "time", clock)
    monkeypatch.setattr(workermod, "_last_beat_at", float("-inf"))
    if backoff is not None:
        monkeypatch.setattr(workermod, "backoff_delay", lambda *_a: backoff)
    s = get_settings()
    assert (s.grading_breaker_threshold, s.grading_breaker_cooldown, s.grading_poll_interval) == (3, 60.0, 2.0)
    beats = _beats_on(monkeypatch, clock)
    stopping = {"flag": False}
    passes: list = []

    def stub_pass(db, s_, breaker):
        passes.append(clock.t)
        workermod._beat(db)                # a real pass ends with a beat
        if len(passes) > len(outcomes):
            stopping["flag"] = True
            return []
        if outcomes[len(passes) - 1] == "fail":
            breaker.on_failure(clock.time())
        else:
            breaker.on_success()
        return ["a row"]
    monkeypatch.setattr(workermod, "_grading_pass", stub_pass)
    workermod._grading_loop(stopping, s)
    return beats, passes


def _reasons_between(beats, start, end):
    return [r for t, r in beats if start < t < end and r]


def test_the_third_failing_batch_writes_waiting_with_the_cooldowns_time(monkeypatch):
    """A4-R3 · the third failing batch opens the breaker. The next wait is the open breaker's, "grading waiting" with
    the cooldown's end, never the back-off's "grading slowed"; and the next try happens at the time it names."""
    beats, passes = _loop_on_clock(monkeypatch, ["fail", "fail", "fail"])
    opened = passes[2]
    after = _reasons_between(beats, opened, passes[3])
    assert after, beats
    assert all(r.startswith(workermod.PAUSED_REASON_PREFIXES["waiting"]) for r in after), after
    assert {r.rsplit(" at ", 1)[1] for r in after} == {_utc(opened + 60.0) + " UTC"}, after
    assert passes[3] - opened == 60.0, "the next try did not happen at the time the reason named"


def test_a_failed_half_open_trial_writes_waiting_again(monkeypatch):
    beats, passes = _loop_on_clock(monkeypatch, ["fail", "fail", "fail", "fail"])
    trial = passes[3]
    after = _reasons_between(beats, trial, passes[4])
    assert after and all(r.startswith(workermod.PAUSED_REASON_PREFIXES["waiting"]) for r in after), after
    assert {r.rsplit(" at ", 1)[1] for r in after} == {_utc(trial + 60.0) + " UTC"}, after
    assert passes[4] - trial == 60.0


def test_a_closed_breaker_with_failures_writes_slowed_once_a_beat_is_due(monkeypatch):
    """One failing batch, the breaker still closed, a 12 s back-off: the pass beat as it ended, so the wait's first
    beat comes once `_BEAT_EVERY` has passed, and it reads "slowed" with the time the next try happens."""
    beats, passes = _loop_on_clock(monkeypatch, ["fail"], backoff=12.0)
    during = [(t - passes[0], r) for t, r in beats if passes[0] < t < passes[1] and r]
    assert [round(t, 6) for t, _ in during] == [5.0, 10.0], during
    assert all(r == workermod.PAUSED_REASON_PREFIXES["slowed"] + "1 failing batch in a row; the next try is at "
               + _utc(passes[0] + 12.0) + " UTC" for _, r in during), during
    assert passes[1] - passes[0] == 12.0


# -- rework 4 · a dead worker never reads as waiting or slowed (A4-R4); the empty payload has the key (A4-R5); the
# breaker check agrees with the worker (A4-R6) -----------------------------------------------------------------------

WAITING = ("grading waiting: the circuit breaker opened after 3 failing batches in a row; "
           "it tries again at 14:03:20 UTC")
SLOWED = "grading slowed: 1 failing batch in a row; the next try is at 14:03:20 UTC"
PAUSED = "grading paused: the login role 'foxy' cannot take db_app_role 'foxy_app' (ProgrammingError)"


def _staff_health(make_staff, staff_login, *, age_sql: str | None, reason) -> dict:
    """The staff health payload with the heartbeat `age_sql` old (None: no beat at all) and `reason` persisted."""
    with engine.begin() as c:
        c.execute(text("UPDATE worker_heartbeat SET beat_at = " + ("NULL" if age_sql is None else f"now() - {age_sql}")
                       + ", paused_reason = :r WHERE id = 1"), {"r": reason})
    staff = make_staff(role="viewer")
    return staff_login(staff["email"], staff["password"]).get("/admin/v1/health").json()


@pytest.mark.parametrize("age_sql", ["interval '10 minutes'", None], ids=["stale", "missing"])
@pytest.mark.parametrize("reason", [WAITING, SLOWED, PAUSED], ids=["waiting", "slowed", "paused"])
def test_a_dead_worker_names_no_kind_and_no_breaker_state(client, make_staff, staff_login, age_sql, reason):
    """A4-R4, A4-R6 · with the heartbeat stale or missing nothing is known about the worker now: no kind (a reason
    left behind by a dead worker says "resumes by itself" beside a retry time in the past), and the breaker check
    stays unavailable. The reason itself is still handed over, as what the worker last wrote."""
    body = _staff_health(make_staff, staff_login, age_sql=age_sql, reason=reason)
    worker, breaker = body["worker"], body["circuit_breaker"]
    assert worker["status"] in ("stale", "missing") and worker["paused_kind"] is None, worker
    assert worker["paused_reason"] == reason, worker
    # #483 · not "process-local and not persisted": since A4-R6 the breaker is read from the worker's beat, so what
    # makes it unknown here is a beat too old (or none), and the detail says that.
    assert breaker["state"] == "unavailable", breaker
    assert "heartbeat" in breaker["detail"] and "not persisted" not in breaker["detail"], breaker


@pytest.mark.parametrize("reason, status", [(None, "ok"), (SLOWED, "ok"), (WAITING, "degraded")],
                         ids=["grading", "slowed", "waiting"])
def test_an_open_breaker_marks_the_health_degraded(client, make_staff, staff_login, reason, status):
    """#483 · an open breaker means no row is graded until its trial: the overall status says degraded, as a stale
    worker does. Grading and a back-off are the controls (nothing else here degrades the payload)."""
    body = _staff_health(make_staff, staff_login, age_sql="interval '1 second'", reason=reason)
    assert body["worker"]["status"] == "ok", body["worker"]
    assert body["status"] == status, {k: body[k] for k in ("status", "circuit_breaker", "grading", "backup")}


@pytest.mark.parametrize("reason, state, says", [
    (None, "closed", "grading"),
    (WAITING, "open", "it tries again at 14:03:20 UTC"),
    (SLOWED, "closed", "backing off: 1 failing batch in a row; the next try is at 14:03:20 UTC"),
    (PAUSED, "closed", "grading is paused for another reason"),
], ids=["grading", "waiting", "slowed", "paused"])
def test_while_fresh_the_breaker_check_reads_the_workers_last_beat(client, make_staff, staff_login, reason, state,
                                                                   says):
    """A4-R6 · the breaker's state lives in the worker's process; its last beat carries it. Open while it waits out
    the cooldown, with the retry time; closed while it backs off, or grades."""
    body = _staff_health(make_staff, staff_login, age_sql="interval '1 second'", reason=reason)
    breaker = body["circuit_breaker"]
    assert body["worker"]["status"] == "ok", body["worker"]
    assert breaker["state"] == state and says in breaker["detail"], breaker
    assert breaker["detail"].startswith("from the worker's last beat"), breaker


def test_the_empty_payload_names_the_kind_too():
    """A4-R5 · #122: a key that only appears on the happy path cannot be read as "checked and fine"."""
    from datetime import datetime, timezone
    from app.routers.admin_health import _empty_health
    worker = _empty_health(datetime.now(timezone.utc))["worker"]
    assert "paused_kind" in worker and worker["paused_kind"] is None, worker

