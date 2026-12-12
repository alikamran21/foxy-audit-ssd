"""#483 · the grading loop's edge settings and its clock.

- A wait setting that is not a finite, non-negative number (a `nan` cooldown, back-off ceiling or poll interval) made
  `_wait_beating` or `_interruptible_sleep` return at once, so the loop spun; `config.Settings` refuses one at start.
- `backoff_ceiling` raised `OverflowError` once a batch had failed 1025 times in a row (a breaker threshold above
  that), which nothing in `_grading_loop` catches; its exponent is capped, with the same answer below that.
- The breaker opened on the wall clock while its wait ran on the monotonic one, so a clock step moved the half-open
  trial: a forward step cut the cooldown short, a backward one stretched it. The breaker now runs on the monotonic
  clock, and only the reason's clock time is read from the wall.

No database: the beat, the claim and the grade are stubs, and the clock is a fake whose wall can step.
"""

from __future__ import annotations

import math
from datetime import datetime, timezone
from pathlib import Path

import pytest
from pydantic import ValidationError

from app import worker as workermod
from app.config import Settings, get_settings

_WAITS = ("grading_breaker_cooldown", "grading_max_backoff", "grading_poll_interval")


@pytest.mark.parametrize("value", [float("nan"), float("inf"), -1.0], ids=["nan", "inf", "negative"])
@pytest.mark.parametrize("name", _WAITS)
def test_a_wait_setting_that_is_not_a_finite_non_negative_number_is_refused(name, value):
    with pytest.raises(ValidationError, match=name):
        Settings(_env_file=None, **{name: value})


@pytest.mark.parametrize("name", _WAITS)
def test_zero_and_the_defaults_still_load(name):
    assert getattr(Settings(_env_file=None, **{name: 0.0}), name) == 0.0
    assert math.isfinite(getattr(Settings(_env_file=None), name))


def test_the_backoff_ceiling_never_overflows_and_keeps_its_answers():
    for failures in (1025, 1026, 10**6):
        assert workermod.backoff_ceiling(failures, 2.0, 60.0) == 60.0
        assert 30.0 <= workermod.backoff_delay(failures, 2.0, 60.0) <= 60.0
    # The cap changes nothing a reachable failure count could give: the old formula, wherever it did not raise.
    for failures in range(0, 1025):
        old = 2.0 if failures <= 0 else min(1e308, 2.0 * (2 ** (failures - 1)))
        assert workermod.backoff_ceiling(failures, 2.0, 1e308) == old, failures


class _SteppingClock:
    """The worker module's clock: `monotonic` only moves when the loop sleeps; the wall is the same plus `step`."""

    def __init__(self):
        self.t, self.step = 1_000_000.0, 0.0

    def monotonic(self) -> float:
        return self.t

    def time(self) -> float:
        return self.t + self.step

    def sleep(self, seconds: float) -> None:
        self.t += seconds


def _stub_the_database(monkeypatch, clock, beats: list) -> None:
    class _Db:
        def rollback(self):
            pass

        def close(self):
            pass
    monkeypatch.setattr(workermod, "time", clock)
    monkeypatch.setattr(workermod, "SessionLocal", _Db)
    monkeypatch.setattr(workermod, "_last_beat_at", float("-inf"))
    monkeypatch.setattr(workermod, "_beat", lambda db, reason=None: beats.append((clock.t, reason)))
    monkeypatch.setattr(workermod, "_grading_role_ready", lambda db: True)
    monkeypatch.setattr(workermod, "_handle_failure", lambda *a: None)


def _a_failing_batch(monkeypatch) -> None:
    """One claimed row whose grade raises: the batch the real pass counts as a systemic failure."""
    def raises(db, row):
        raise RuntimeError("the judge is down")
    monkeypatch.setattr(workermod, "_claim_batch", lambda db, batch, stuck: ["a row"])
    monkeypatch.setattr(workermod, "_grade_one", raises)


def test_the_pass_opens_the_breaker_on_the_monotonic_clock(monkeypatch):
    clock, beats = _SteppingClock(), []
    clock.step = 3600.0
    _stub_the_database(monkeypatch, clock, beats)
    _a_failing_batch(monkeypatch)
    breaker = workermod.CircuitBreaker(threshold=1, cooldown=60.0)

    workermod._grading_pass(object(), get_settings(), breaker)

    assert breaker.opened_at == clock.monotonic(), (breaker.opened_at, clock.monotonic(), clock.time())


def _utc(ts: float) -> str:
    return datetime.fromtimestamp(ts, timezone.utc).strftime("%H:%M:%S") + " UTC"


@pytest.mark.parametrize("step", [3600.0, -3600.0], ids=["forward", "backward"])
def test_a_wall_clock_step_does_not_move_the_half_open_trial(monkeypatch, step):
    """The breaker opens on the first pass's failing batch (through the real pass); the wall then steps. The trial
    still comes one cooldown (60 s) later, and the reason names the wall time it happens at."""
    clock, beats = _SteppingClock(), []
    _stub_the_database(monkeypatch, clock, beats)
    s = get_settings()
    monkeypatch.setattr(s, "grading_poll_interval", 2.0)
    monkeypatch.setattr(s, "grading_breaker_threshold", 1)
    monkeypatch.setattr(s, "grading_breaker_cooldown", 60.0)
    stopping, passes = {"flag": False}, []
    real_pass = workermod._grading_pass

    def one_pass(db, s_, breaker):
        passes.append(clock.t)
        if len(passes) == 1:
            _a_failing_batch(monkeypatch)
            rows = real_pass(db, s_, breaker)
            clock.step = step                       # an NTP step, right after the breaker opened
            return rows
        stopping["flag"] = True
        return []
    monkeypatch.setattr(workermod, "_grading_pass", one_pass)

    workermod._grading_loop(stopping, s)

    assert passes[1] - passes[0] == 60.0, f"the trial came {passes[1] - passes[0]} s after the breaker opened"
    waiting = {r for _, r in beats if r and r.startswith(workermod.PAUSED_REASON_PREFIXES["waiting"])}
    assert waiting == {workermod.PAUSED_REASON_PREFIXES["waiting"] + "the circuit breaker opened after 1 failing "
                       f"batch in a row; it tries again at {_utc(passes[1] + step)}"}, waiting


def test_the_verifier_readme_names_the_receipt_with_no_sender():
    """#483 · the human "submitter:" line says "the receipt names no sender" when a receipt has no `from`; the README
    described every other case of that line."""
    root = Path(__file__).resolve().parents[2] / "verifier"
    phrase = "the receipt names no sender"
    assert phrase in (root / "foxy_verify.py").read_text(encoding="utf-8"), "the verifier no longer prints it"
    readme = " ".join((root / "README.md").read_text(encoding="utf-8").split())
    assert phrase in readme, "verifier/README.md does not say what the human line prints for a receipt with no sender"
