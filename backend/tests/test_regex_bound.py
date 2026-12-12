"""#441 (IR-20) · every `re` pattern the backend compiles finishes in linear time on customer-supplied input.

The backend's rules engine (`policy_engine.py`) reads metadata dicts and compiles no regex. What does run on
customer-supplied values is the validators and the judge's input hygiene: every `re.Pattern` reachable from any
`app.*` module's globals is DISCOVERED here, not listed, and driven with long runs of the characters its
quantifiers accept and the near-misses that make a partial match fail late — the same method as
`sdk/tests/test_regex_bound.py`:

  * **the bound:** each run inside `BOUND_S` at 100 000 characters (measured on the owner's laptop, Python 3.13,
    no load: the slowest pattern here takes a few milliseconds);
  * **the growth:** doubling the input may not more than `GROWTH_MAX` the time — linear doubles, quadratic
    quadruples — so a catastrophic pattern fails even on a machine fast enough to finish inside the bound.

One pattern is measured at its REAL maximum input instead: `routers.systems._EMAIL_RE`
(`^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$`) has overlapping classes and would backtrack quadratically on a long adversarial
string, but it only ever sees `owner_email`, which pydantic caps at 320 characters BEFORE the validator runs. The
cap is asserted here, so removing it fails this file.

`Field(pattern=...)` / `Query(pattern=...)` validators are compiled by pydantic-core's Rust `regex` crate, which
guarantees linear time; they are outside `re` and outside this test.

#456 · THE GROWTH IS MEASURED ON THE MEASURING THREAD'S OWN CPU TIME (`time.thread_time`), not the wall clock. A
wall-clock reading counts whatever else the machine is doing: under load the doubled input read x3.3 against the
3.0 limit on a pattern no diff had touched, and a busy thread in this process doubles a wall-clock reading (and
`process_time`, which counts every thread). On Windows that clock ticks every 15.6 ms, so each sample repeats the
match until it holds `SAMPLE_S` of CPU (the tick is then under 8% of it). The growth is judged only above
`FLOOR_S` a pass, under which a ratio is noise, first on one sample a side of `FIRST_SAMPLE_S`; a ratio over `SUSPECT`
is measured again, the best of `REPS` samples of `SAMPLE_S` a side, taken half then full in turn, before it
can fail. (A quadratic pattern should
read about x4; under heavy load its first sample read x2.5, so the re-measure starts at x2.2.) Ranking the probes and the
catastrophe ladder stay single wall-clock passes: neither judges a growth. Three tests hold the method itself: time
off the CPU is not counted, a busy thread on the full side alone does not make a linear pattern look superlinear,
and a pattern that backtracks is still caught.
"""

from __future__ import annotations

import contextlib
import importlib
import pkgutil
import re
import threading
import time

import app

BOUND_S = 1.0
GROWTH_MAX = 3.0
SIZE = 100_000
#: pattern -> (the model field that bounds its input, that field's max_length)
FIELD_BOUNDED = {"app.routers.systems._EMAIL_RE": ("owner_email", 320)}
UNITS = ["a", "A", "1", "_", "-", " ", ".", "@", "a@", "a.", "a@.", "@.", "\x00", "\x1f", "‪", "<", '"',
         "\\", "'", "é", "a b", "a-"]


class _BytesPattern:
    """A bytes pattern, driven with the same units UTF-8 encoded. Lane intern part B · `app.file_checks` reads an
    uploaded PDF's bytes with bytes patterns, input from outside as much as any field's, so they are timed too."""

    def __init__(self, rx):
        self.rx = rx

    def finditer(self, text):
        return self.rx.finditer(text.encode("utf-8") if isinstance(text, str) else text)


def _patterns() -> dict:
    found = {}
    for info in pkgutil.walk_packages(app.__path__, "app."):
        if info.name.startswith("app.bundled"):      # a verbatim copy of the standalone verifier CLI
            continue
        mod = importlib.import_module(info.name)
        for name, value in vars(mod).items():
            if isinstance(value, re.Pattern):
                found.setdefault(f"{info.name}.{name}",
                                 _BytesPattern(value) if isinstance(value.pattern, bytes) else value)
    return found


def _run(rx, text) -> float:
    t0 = time.perf_counter()
    for _ in rx.finditer(text):
        pass
    return time.perf_counter() - t0


#: #456 · the clock the growth is judged on, and how it is sampled (see the module docstring)
CLOCK = time.thread_time
SAMPLE_S = 0.2
FIRST_SAMPLE_S = 0.1
FLOOR_SAMPLE_S = 0.05
REPS = 5
FLOOR_S = 0.005
#: under heavy load a quadratic pattern's first ratio read x2.50 (iris-b9 gate): re-measure well below the limit
SUSPECT = 2.2


def _cpu(matcher, text, sample_s=SAMPLE_S) -> float:
    """CPU seconds of this thread per pass of `matcher` over `text`, over as many passes as fill `sample_s`."""
    passes, t0 = 0, CLOCK()
    while True:
        for _ in matcher.finditer(text):
            pass
        passes += 1
        spent = CLOCK() - t0
        if spent >= sample_s:
            return spent / passes


def _growth(matcher, unit, size, during_full=contextlib.nullcontext) -> tuple:
    """The per-pass CPU at half and at full size: one FIRST_SAMPLE_S sample a side, and when their ratio is over
    SUSPECT, the best of REPS interleaved SAMPLE_S samples a side instead. `during_full` wraps the full side alone: the load test busies a thread there."""
    half, full = unit * max(1, size // 2 // len(unit)), unit * max(1, size // len(unit))

    def pair(sample_s):
        h = _cpu(matcher, half, sample_s)
        with during_full():
            f = _cpu(matcher, full, sample_s)
        return h, f

    t_half, t_full = pair(FIRST_SAMPLE_S)
    if t_full / max(t_half, 1e-9) > SUSPECT:
        # interleaved, half then full, so load that comes and goes falls on both sides alike (iris-b9 gate: a
        # linear pattern read x3.0 when every half sample ran before every full one on a busy laptop)
        pairs = [pair(SAMPLE_S) for _ in range(REPS)]
        t_half, t_full = min(h for h, _ in pairs), min(f for _, f in pairs)
    return t_half, t_full

#: A climb from a few characters: a linear rx takes microseconds at every size here, so the first size
#: slower than TINY_LIMIT_S is a catastrophic (exponential) pattern — caught at a few dozen characters instead of
#: hanging the suite on the 20 000-character probe below, which `re` cannot interrupt.
LADDER = (8, 12, 16, 20, 24, 28, 32, 48, 64, 128, 256, 512, 1024, 2048)
TINY_LIMIT_S = 0.05


def _catastrophic(rx, unit):
    for size in LADDER:
        t = _run(rx, (unit * size)[:size])
        if t > TINY_LIMIT_S:
            return size, t
    return None


def test_the_discovery_is_not_blind():
    found = _patterns()
    for must in ("app.judge._CONTROL_CHARS", "app.schemas._RAW_TAG_PATTERN", "app.routers.systems._EMAIL_RE",
                 "app.routers.admin_campaigns._OFFER_ID", "app.routers.passport._CSS_UNSAFE",
                 "app.file_checks._TOKEN"):
        assert must in found, f"{must} was not discovered"
    assert set(FIELD_BOUNDED) <= set(found)


def test_the_bounded_pattern_really_is_bounded_by_its_field():
    from app.routers import systems

    for name, (field, cap) in FIELD_BOUNDED.items():
        caps = set()
        for model in (getattr(systems, n) for n in dir(systems)):
            fields = getattr(model, "model_fields", None)
            if isinstance(fields, dict) and field in fields:
                caps |= {m.max_length for m in fields[field].metadata if hasattr(m, "max_length")}
        assert caps == {cap}, f"{name} relies on {field} being capped at {cap}; the models say {caps}"


def test_every_backend_pattern_is_linear_and_inside_the_bound():
    slow, superlinear, worst = [], [], (0.0, "", "")
    for name, rx in sorted(_patterns().items()):
        blown = [(u, c) for u in UNITS for c in [_catastrophic(rx, u)] if c]
        if blown:
            unit, (size, t) = blown[0]
            superlinear.append(f"{name} on {unit!r}: CATASTROPHIC — {t:.2f}s at only {size} characters")
            continue
        size = FIELD_BOUNDED[name][1] if name in FIELD_BOUNDED else SIZE
        probes = sorted(((_run(rx, u * max(1, size // 5 // len(u))), u) for u in UNITS), reverse=True)[:3]
        for _t, unit in probes:
            full = unit * max(1, size // len(unit))
            quick = _run(rx, full)          # wall clock >= this thread's CPU: under the floor here, under it in CPU
            t_full = quick if quick <= FLOOR_S else _cpu(rx, full, FLOOR_SAMPLE_S)
            worst = max(worst, (t_full, name, unit))
            if t_full > BOUND_S:
                slow.append(f"{name} on {unit!r}x{size}: {t_full:.2f}s")
            if t_full <= FLOOR_S:
                continue                                  # too quick for a ratio to mean anything
            t_half, t_full = _growth(rx, unit, size)
            if t_full / max(t_half, 1e-9) > GROWTH_MAX:
                superlinear.append(f"{name} on {unit!r}: x{t_full / t_half:.1f}")
    assert not superlinear, "backend patterns whose time grows faster than the input:\n" + "\n".join(superlinear)
    assert not slow, "backend patterns over the bound:\n" + "\n".join(slow)
    print(f"slowest: {worst[1]} on {worst[2]!r} — {worst[0] * 1000:.2f} ms")


@contextlib.contextmanager
def _busy_thread():
    """Another thread of this process burning CPU and contending for the GIL, while the block runs."""
    stop = threading.Event()

    def spin():
        n = 0
        while not stop.is_set():
            n += 1

    worker = threading.Thread(target=spin, daemon=True)
    worker.start()
    try:
        yield
    finally:
        stop.set()
        worker.join()


#: #456 · the method's own controls: one pass of LINEAR over a run of "1" is one match, linear; BACKTRACKS fails
#: at every start position after consuming the rest of the run, so it is quadratic.
LINEAR, BACKTRACKS = re.compile(r"[^x]+"), re.compile(r"1+x")


def test_a_busy_thread_does_not_make_a_linear_pattern_look_superlinear():
    """A wall-clock reading of the full side, taken while another thread spins, roughly doubles: x3.6 here for a
    linear pattern, a false failure. The measuring thread's CPU time does not move. #473 · 50 million characters, not
    10: Linux's CPython (WSL's 3.14 on the owner's laptop) runs LINEAR over 10 million in 2.7 ms, under FLOOR_S, so
    the control could not be judged there; the laptop's Windows build takes 7.6 ms."""
    t_half, t_full = _growth(LINEAR, "1", 50_000_000, during_full=_busy_thread)
    assert t_full > FLOOR_S, f"the control is too quick to be judged ({t_full * 1000:.1f} ms)"
    assert t_full / t_half <= GROWTH_MAX, f"a linear pattern read x{t_full / t_half:.2f} under a busy thread"


def test_the_growth_check_still_catches_a_pattern_that_backtracks():
    """A quadratic pattern reads about x4 a doubling, over GROWTH_MAX. #487 · 12 000 characters, not 4 000: GitHub's
    Linux runner ran BACKTRACKS over 4 000 in 4.2 ms, under FLOOR_S, so the control could not be judged there (WSL's
    3.14 on the owner's laptop takes 5.7 ms, the laptop's Windows build 14.5 ms). The time grows as the square of the
    size, so 12 000 is nine times the work: about 49 ms on WSL and 135 ms on Windows, and nine times 4.2 ms on that
    runner, over seven times the floor."""
    t_half, t_full = _growth(BACKTRACKS, "1", 12_000)
    assert t_full > FLOOR_S, f"the control is too quick to be judged ({t_full * 1000:.1f} ms)"
    assert t_full / t_half > GROWTH_MAX, f"a quadratic pattern read only x{t_full / t_half:.2f}"


class _HalfAsleep:
    """A matcher each of whose passes spends about 1 ms on the CPU and 15 ms asleep."""

    def finditer(self, text):
        end = time.perf_counter() + 0.001
        while time.perf_counter() < end:
            pass
        time.sleep(0.015)
        return iter(())


def test_time_off_the_cpu_is_not_counted():
    """#456 · the property the clock exists for: a pass is charged the CPU it used, not the time the thread spent off
    the CPU (asleep here; preempted by other load, or waiting for the GIL, in a real run). A wall clock reads 16 ms
    or more a pass here. A full SAMPLE_S: Windows charges CPU a 15.6 ms tick at a time to the thread running at the
    tick, so a thread that works in short bursts needs a dozen ticks to be read fairly."""
    per_pass = _cpu(_HalfAsleep(), "", SAMPLE_S)
    assert per_pass < 0.005, f"a pass was charged {per_pass * 1000:.1f} ms; it used about 1 ms of CPU"
