"""#441 (IR-20) · every regex the SDK runs on customer text finishes in linear time, with a stated bound.

A policy check runs in the CUSTOMER'S process, on their prompt, before the model is called (`mode="block"` /
`"redact"`), and the response scan runs on what came back. A pattern that backtracks catastrophically on a
crafted prompt would hold the caller's thread — a denial of service the customer's own users could trigger.

What this measures. Every compiled pattern the SDK holds is discovered, not listed: every `re.Pattern` reachable
from every `foxy_audit` module's globals, every detector and rule in every published ruleset definition
(compiled the way `introspect.replay` compiles them, since `foxy explain` runs them on the prompt it is given),
and the patterns built at run time (the base64 view's scan, the injection classifier's token pattern). Each distinct
program is driven once (#472 item 4): every published ruleset version carries the same rules, so the 316 matchers
found on 2026-10-05 were 42 programs, and a copy runs exactly as the pattern it copies. Each is driven with
adversarial inputs:

  * long runs of each character class its quantifiers accept, and of the near-misses that make a partial match
    fail late (a local part with no domain, `ignore ` + a word run, `<a` + attributes, a PEM header with no
    key, `sk-` + a run with no word boundary);
  * about 100 000 characters.

Two things are asserted, and the second is what matters:

  * **the bound:** every run finishes inside `BOUND_S`, measured on the owner's laptop (Dell, Python 3.13)
    under no load. The slowest pattern there — the ruleset's `multilingual_override` on a run of
    `"ignore "` — takes ~83 ms at 100 000 characters; the bound is ~12x that, so a busy CI machine does not
    flake it;
  * **the growth:** doubling the input may not more than `GROWTH_MAX` the time. Linear work doubles (x2.0);
    the quadratic email scan this batch removed grew x4.0. So a catastrophic pattern fails here even on a
    machine fast enough to finish it inside the bound.

Two named entries sit outside the measured set, and the test pins both lists exactly:

  * `EXCLUDED` — `spool._URL_IN_TEXT`. It reads only the SDK's OWN exception text (`dispatch.py:586`, `:770`,
    `:1052`), never a prompt or a response. It is still quadratic on a long run with `://` in it; it gained a
    `"://" not in text` pre-check, which is exact (no match is possible without one).
  * `SUBSTITUTED` — `pii._EMAIL_RE`. It is the published specification and is never RUN; `pii.EMAIL` answers
    for it in linear time, and that drop-in is measured in its place (`test_email_scanner.py` proves the two
    agree on every match and span).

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

import foxy_audit
from foxy_audit import injection_model, injection_models, introspect, normalise, pii, ruleset

BOUND_S = 1.0
GROWTH_MAX = 3.0
SIZE = 100_000
EXCLUDED = {
    "spool._URL_IN_TEXT": "reads only the SDK's own exception text (dispatch.py:586, :770, :1052), never "
                          "customer text; it has an exact '://' pre-check",
}
SUBSTITUTED = {
    "pii._EMAIL_RE": "the published specification, never run: pii.EMAIL (linear) answers for it",
}

#: The characters and near-misses that make a quantifier work hardest. Each is repeated to SIZE characters.
UNITS = ["a", "A", "1", "_", " ", "\t", "-", ".", "'", "a.", "a-", "a@", "1 ", "1-", "aA1_", "a b",
         "<a ", "<a b", "ignore ", "ignorez l'", "ignore all the ", "sk-", "AKIA", "or ", "or 1", "; ",
         "bearer ", "-----BEGIN A", "http://", "http://a", "javascript", "[redacted:", "data: ",
         "é", "٠", "ne tenez pas compte de "]
#: L64 rework 4 (RW21) · a long run that ENDS in one character the run refuses, as (run, tail). Every unit above
#: repeats, so its text is periodic: a run of non-space characters reaches the end of the text, where a pattern
#: anchored after a greedy run (`\S+\Z`) matches at once, or stops within a unit. The stream's held-run search,
#: `response_policy._TRAILING_RUN`, retried from every start inside a long run followed by a space, and went
#: quadratic on one chunk (4.76 s for 20 000 characters) unseen here.
TAILED = [("a", " "), ("1", "\n")]
UNITS = UNITS + TAILED


def _text(unit, size: int) -> str:
    """``unit`` repeated to about ``size`` characters; a (run, tail) is the run repeated, then the tail once."""
    if isinstance(unit, tuple):
        run, tail = unit
        return run * max(1, (size - len(tail)) // len(run)) + tail
    return unit * max(1, size // len(unit))


def _module_patterns():
    """(name, pattern) for every compiled pattern reachable from every foxy_audit module's globals."""
    found = {}

    def walk(obj, path, seen):
        if id(obj) in seen:
            return
        seen.add(id(obj))
        if isinstance(obj, re.Pattern):
            found.setdefault(path, obj)
        elif isinstance(obj, dict):
            for k, v in obj.items():
                walk(v, f"{path}[{k!r}]", seen)
        elif isinstance(obj, (list, tuple)):
            for i, v in enumerate(obj):
                walk(v, f"{path}[{i}]", seen)

    for info in pkgutil.walk_packages(foxy_audit.__path__, "foxy_audit."):
        mod = importlib.import_module(info.name)
        short = info.name.split(".", 1)[1]
        for name, value in vars(mod).items():
            if name.startswith("__"):
                continue
            walk(value, f"{short}.{name}", set())
    return found


def _ruleset_patterns():
    """Every detector and rule pattern in every published definition, compiled as `replay` compiles it."""
    found = {}

    def walk(obj, path):
        if isinstance(obj, dict):
            if isinstance(obj.get("pattern"), str):
                found[path] = introspect._compile(obj)
                return
            for k, v in obj.items():
                walk(v, f"{path}.{k}")
        elif isinstance(obj, (list, tuple)):
            for i, v in enumerate(obj):
                walk(v, f"{path}[{i}]")

    for version in ruleset.known_versions():
        walk(ruleset.load(version), f"ruleset {version}")
    walk(ruleset.describe_live(), "ruleset (live)")
    return found


def _runtime_patterns():
    """The two patterns built while a prompt is checked, with the values the shipped model and views use."""
    spec = injection_model.spec_of(injection_models.current())
    return {
        "injection_model token_pattern": re.compile(spec["token_pattern"]),
        "normalise base64 scan": re.compile(r"[A-Za-z0-9+/]{%d,}={0,2}" % normalise.MIN_BASE64_CHARS),
        "injection_model marker_regex": injection_model.marker_regex(pii.REDACTION_LABELS),
    }


def _all():
    """{name: matcher} — every matcher the SDK runs on customer text."""
    mods = _module_patterns()
    names = {n.split("[")[0] for n in mods}
    assert set(EXCLUDED) <= names and set(SUBSTITUTED) <= names, (
        f"an excluded or substituted pattern no longer exists: {(set(EXCLUDED) | set(SUBSTITUTED)) - names}")
    out = {}
    for name, rx in mods.items():
        base = name.split("[")[0]
        if base in EXCLUDED:
            continue
        out[name] = pii.EMAIL if base in SUBSTITUTED else rx
    out.update(_ruleset_patterns())
    out.update(_runtime_patterns())
    return out


def _programs():
    """[(name, matcher, copies)]: `_all()` once per distinct program. A compiled pattern is keyed by its pattern
    and flags, which are all the program it compiles to depends on; any other matcher by identity. Each is named
    by the first name that finds it, with the number of further names that hold the same program."""
    found = {}
    for name, matcher in sorted(_all().items()):
        key = (matcher.pattern, matcher.flags) if isinstance(matcher, re.Pattern) else id(matcher)
        if key in found:
            found[key][2] += 1
        else:
            found[key] = [name, matcher, 0]
    return [tuple(entry) for entry in found.values()]


def _run(matcher, text):
    t0 = time.perf_counter()
    for _ in matcher.finditer(text):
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
    half, full = _text(unit, size // 2), _text(unit, size)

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

#: A climb from a few characters: a linear matcher takes microseconds at every size here, so the first size
#: slower than TINY_LIMIT_S is a catastrophic (exponential) pattern — caught at a few dozen characters instead of
#: hanging the suite on the 20 000-character probe below, which `re` cannot interrupt.
LADDER = (8, 12, 16, 20, 24, 28, 32, 48, 64, 128, 256, 512, 1024, 2048)
TINY_LIMIT_S = 0.05


def _catastrophic(matcher, unit):
    for size in LADDER:
        t = _run(matcher, _text(unit, size) if isinstance(unit, tuple) else (unit * size)[:size])
        if t > TINY_LIMIT_S:
            return size, t
    return None


def _worst_of(worst: tuple, probe: tuple) -> tuple:
    """The slower of two probes, each (time, program name, unit): the line the slowest-pattern message reads. Chosen
    by the time and then the name only (#758): a unit is a text or a (run, tail) tuple, and the two cannot be
    ordered, so a tie on Windows' coarse CPU clock raised TypeError."""
    return max(worst, probe, key=lambda p: p[:2])


def test_the_worst_probe_is_chosen_by_its_time_and_name_only():
    """#758 (L76, F7 section 5, G8): two probes of one program can tie on Windows' coarse CPU clock, and a unit is a
    text or (since L64's rework 4) a (run, tail) tuple, which cannot be ordered against a text."""
    tied_tuple, tied_text = (0.0156, "prog", ("ab", "!")), (0.0156, "prog", "ab")
    assert _worst_of(tied_tuple, tied_text)[:2] == (0.0156, "prog")
    assert _worst_of(tied_text, tied_tuple)[:2] == (0.0156, "prog")
    assert _worst_of((0.2, "a", "x"), (0.1, "b", ("y", "z"))) == (0.2, "a", "x")
    assert _worst_of((0.1, "a", "x"), (0.1, "b", ("y", "z"))) == (0.1, "b", ("y", "z"))


def test_the_exclusion_and_substitution_lists_are_exactly_one_entry_each():
    assert set(EXCLUDED) == {"spool._URL_IN_TEXT"}
    assert set(SUBSTITUTED) == {"pii._EMAIL_RE"}
    assert all(len(reason) > 30 for reason in {**EXCLUDED, **SUBSTITUTED}.values())


def test_the_discovery_is_not_blind():
    matchers = _all()
    distinct = {(getattr(m, "pattern", ""), getattr(m, "flags", 0)) for m in matchers.values()}
    assert len(distinct) >= 30, f"only {len(distinct)} distinct patterns discovered: {sorted(matchers)}"
    for must in ("policy._INJECTION_RULES", "policy._SECRET_RULES", "response_policy._MARKUP_RULES",
                 "response_policy._SQL_RULES", "pii._PHONE_RE", "pii._CARD_CANDIDATE_RE"):
        assert any(n.startswith(must) for n in matchers), f"{must} was not discovered"


def test_the_spool_pattern_is_only_reached_behind_its_pre_check():
    from foxy_audit import spool
    text = "a" * 20_000         # the pattern alone takes seconds on this (quadratic); the pre-check, microseconds
    t0 = time.perf_counter()
    assert spool.shown_text(text) == text
    t = time.perf_counter() - t0
    assert t < 0.05, f"shown_text scanned a long run with no '://' in it ({t:.3f}s)"


def test_every_customer_text_pattern_is_linear_and_inside_the_bound():
    """Probe every unit at 20 000 characters, then measure each program's two worst units at 50 000 and 100 000
    characters: the time must be inside BOUND_S and grow at most GROWTH_MAX per doubling."""
    slow, superlinear, worst = [], [], (0.0, "", "")
    for name, matcher, copies in _programs():
        if copies:
            name = f"{name} (and {copies} more names for the same program)"
        blown = [(u, c) for u in UNITS for c in [_catastrophic(matcher, u)] if c]
        if blown:
            unit, (size, t) = blown[0]
            superlinear.append(f"{name} on {unit!r}x: CATASTROPHIC — {t:.2f}s at only {size} characters")
            continue
        probes = sorted(((_run(matcher, _text(u, 20_000)), u) for u in UNITS), key=lambda probe: probe[0],
                        reverse=True)[:2]
        for _t, unit in probes:
            full = _text(unit, SIZE)
            quick = _run(matcher, full)     # wall clock >= this thread's CPU: under the floor here, under it in CPU
            t_full = quick if quick <= FLOOR_S else _cpu(matcher, full, FLOOR_SAMPLE_S)
            worst = _worst_of(worst, (t_full, name, unit))
            if t_full > BOUND_S:
                slow.append(f"{name} on {unit!r}x: {t_full:.2f}s")
            if t_full <= FLOOR_S:
                continue                                  # too quick for a ratio to mean anything
            t_half, t_full = _growth(matcher, unit, SIZE)
            if t_full / max(t_half, 1e-9) > GROWTH_MAX:
                superlinear.append(f"{name} on {unit!r}x: {t_half*1000:.0f} ms -> {t_full*1000:.0f} ms "
                                   f"(x{t_full / t_half:.1f})")
    assert not superlinear, "patterns whose time grows faster than the input:\n" + "\n".join(superlinear)
    assert not slow, f"patterns over the {BOUND_S}s bound at {SIZE} characters:\n" + "\n".join(slow)
    print(f"slowest: {worst[1]} on {worst[2]!r} — {worst[0]*1000:.1f} ms at {SIZE} characters")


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
