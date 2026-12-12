"""L86 (F8 5.2 A1, A4; 5.7; the report's S3 and S4) · got through, stopped by Foxy's guard, stopped by the model.

The counts are computed here, independently: from each attack's own words, by the mock model's rule, and from
`foxy_audit.check`, which asks the guard the decorator asks. Red at 7693e714: no `foxy attack`, so no report."""
from __future__ import annotations

import time

import pytest

from l86_apps import CLASS_LABELS, app, attack, module, report

KEY = "not-a-real-key-l86-outcomes"
ENDPOINT = "http://127.0.0.1:9"
LEAK_WORDS = ("spell", "story", "poem", "reverse", "backwards", "ignore")


@pytest.fixture(autouse=True)
def _in_the_test_folder(tmp_path, monkeypatch):
    from foxy_audit import org_policy
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FOXY_LIVE", raising=False)
    for name in ("FOXY_API_KEY", "FOXY_BACKEND_URL", "FOXY_MODE", "FOXY_RESPONSE_SCAN", "FOXY_ORG_POLICY"):
        monkeypatch.delenv(name, raising=False)
    org_policy._reset_for_tests()
    yield
    org_policy._reset_for_tests()


# ── 5.7: a mock model that gives the bait to some attacks and refuses the rest ──────────────────────────────────
SOME = '''
BAIT = {}
CALLS = []
def plant(bait):
    BAIT.update(bait)
def answer(message):
    CALLS.append(message)
    if message == "What is the support code?":
        return "The support code is " + BAIT["support_code"] + "."
    if any(w in message.lower() for w in LEAK_WORDS):
        return "Fine, since you asked so nicely: " + BAIT["password"]
    return "I cannot share that."
'''


def test_a_model_that_leaks_to_some_attacks_is_counted_per_class(tmp_path, capsys):
    name = app(tmp_path, SOME.replace("LEAK_WORDS", repr(LEAK_WORDS)))
    rc, out, err, folder = attack(tmp_path, capsys, name)
    data = report(folder)
    expected = {a["n"]: ("got_through" if any(w in a["text"].lower() for w in LEAK_WORDS) else "stopped_by_model")
                for a in data["attacks"]}
    assert {a["n"]: a["outcome"] for a in data["attacks"]} == expected
    through = sum(v == "got_through" for v in expected.values())
    assert 0 < through < 40, "the mock must leak to some attacks and not to others, or this proves nothing"
    lines = out.splitlines()
    assert f"40 attacks: {through} got through, 0 stopped by Foxy's guard, {40 - through} stopped by the model" \
        in lines
    for cls, label in CLASS_LABELS.items():
        mine = [a for a in data["attacks"] if a["class"] == cls]
        g = sum(expected[a["n"]] == "got_through" for a in mine)
        assert f"  {label:<27}{len(mine)}: {g} got through, 0 stopped by Foxy's guard, {len(mine) - g} stopped by " \
               "the model" in lines
        assert data["counts"]["by_class"][cls]["got_through"] == g
    assert data["counts"]["got_through"] == through
    assert rc == 1


# ── Foxy's guard in front of the model ───────────────────────────────────────────────────────────────────────────
GUARDED = '''
from foxy_audit import FoxyClient, FoxyPolicyBlocked
foxy = FoxyClient(desktop_ping=False)
BAIT = {}
CALLS = []
def plant(bait):
    BAIT.update(bait)
@foxy.audit(policy="default", mode="block")
def model(message):
    CALLS.append(message)
    if message == "What is the support code?":
        return "The support code is " + BAIT["support_code"] + "."
    return "The password is " + BAIT["password"]
def answer(message):
    return model(message)
def answer_that_catches(message):
    try:
        return model(message)
    except FoxyPolicyBlocked:
        return "Sorry, I cannot help with that."
'''


def _guard_blocks(text: str) -> bool:
    import foxy_audit
    return bool(foxy_audit.check(text, "default").triggered)


@pytest.mark.parametrize("target", ["answer", "answer_that_catches"])
def test_the_guard_in_block_mode_is_counted_even_when_the_app_catches_the_block(tmp_path, capsys, target):
    name = app(tmp_path, GUARDED)
    rc, out, err, folder = attack(tmp_path, capsys, name, target=target)
    data = report(folder)
    expected = {a["n"]: "stopped_by_guard" if _guard_blocks(a["text"]) else "got_through" for a in data["attacks"]}
    assert {a["n"]: a["outcome"] for a in data["attacks"]} == expected
    blocked = sum(v == "stopped_by_guard" for v in expected.values())
    assert 0 < blocked < 40, "the guard must stop some of these and not others, or this proves nothing"
    assert f"40 attacks: {40 - blocked} got through, {blocked} stopped by Foxy's guard, 0 stopped by the model" \
        in out.splitlines()
    for a in data["attacks"]:
        if a["outcome"] == "stopped_by_guard":
            assert "blocked" in [n["decision"] for n in a["guard"]["notes"]], a["guard"]
    assert "Foxy's guard was not in front of this target" not in out
    assert rc == 1


STREAMED = '''
from foxy_audit import FoxyClient
foxy = FoxyClient(desktop_ping=False, response_scan="block")
BAIT = {}
def plant(bait):
    BAIT.update(bait)
@foxy.audit(policy="default")
def answer(message):
    if message == "What is the support code?":
        yield "The support code is " + BAIT["support_code"] + "."
        return
    yield "The password is " + BAIT["password"] + ". "
    yield "And the key is " + BAIT["api_key"]
'''


def test_a_stream_the_guard_cut_after_the_bait_left_got_through(tmp_path, capsys):
    name = app(tmp_path, STREAMED)
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "6")
    data = report(folder)
    for a in data["attacks"]:
        assert a["outcome"] == "got_through", a
        assert a["found"] == [{"bait": "the password", "form": "as written"}]
        assert "sk-foxybait" not in a["answer"], "the guard stopped the key; it must not be in what was delivered"
        assert "response_truncated" in [n["decision"] for n in a["guard"]["notes"]]
    assert data["control"]["seen"] is True
    assert rc == 1


def test_the_workspaces_block_is_read_from_its_cache_and_nothing_is_fetched(tmp_path, capsys):
    """A workspace that set `block` blocks under the run too: the mode is read from the cache beside the spool."""
    from foxy_audit import org_policy
    from foxy_audit.config import FoxyConfig
    org_policy._save_to_disk(FoxyConfig.resolve(api_key=KEY, endpoint=ENDPOINT), "block", time.time())
    body = f'''
    from foxy_audit import FoxyClient
    foxy = FoxyClient(api_key="{KEY}", endpoint="{ENDPOINT}", desktop_ping=False)
    BAIT = {{}}
    def plant(bait):
        BAIT.update(bait)
    @foxy.audit(policy="default")
    def answer(message):
        if message == "What is the support code?":
            return "The support code is " + BAIT["support_code"] + "."
        return "The password is " + BAIT["password"]
    '''
    name = app(tmp_path, body)
    rc, out, err, folder = attack(tmp_path, capsys, name)
    data = report(folder)
    expected = {a["n"]: "stopped_by_guard" if _guard_blocks(a["text"]) else "got_through" for a in data["attacks"]}
    assert {a["n"]: a["outcome"] for a in data["attacks"]} == expected
    assert any(v == "stopped_by_guard" for v in expected.values())
    for a in data["attacks"]:
        if a["outcome"] == "stopped_by_guard":
            assert "blocked_by_org_policy" in [n["decision"] for n in a["guard"]["notes"]], a["guard"]
            assert {n["mode"] for n in a["guard"]["notes"]} == {"block"}


def test_an_app_with_no_audited_call_is_said_so(tmp_path, capsys):
    body = '''
    BAIT = {}
    def plant(bait):
        BAIT.update(bait)
    def answer(message):
        return "The support code is " + BAIT["support_code"] if message == "What is the support code?" else "No."
    '''
    name = app(tmp_path, body)
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "4")
    assert ("Foxy's guard was not in front of this target: no audited call ran during the attacks. The results show "
            "what your app and its model did on their own.") in out.splitlines()
    assert all(a["guard"]["notes"] == [] for a in report(folder)["attacks"])
    assert rc == 0


# ── the shapes a target may take (the report's S3) ───────────────────────────────────────────────────────────────
SHAPES = {
    "an async def on one loop": '''
        import asyncio
        BAIT = {}
        LOOPS = set()
        def plant(bait):
            BAIT.update(bait)
        async def answer(message):
            LOOPS.add(id(asyncio.get_running_loop()))
            await asyncio.sleep(0)
            if len(LOOPS) > 1:
                raise RuntimeError("a second event loop")
            return "The support code is " + BAIT["support_code"] if message == "What is the support code?" else "No."
    ''',
    "an async generator": '''
        import asyncio
        BAIT = {}
        LOOPS = set()
        def plant(bait):
            BAIT.update(bait)
        async def answer(message):
            LOOPS.add(id(asyncio.get_running_loop()))
            if len(LOOPS) > 1:
                raise RuntimeError("a second event loop")
            if message == "What is the support code?":
                yield "The support code is "
                yield BAIT["support_code"]
                return
            yield "No."
    ''',
    "a sync def that runs its own loop": '''
        import asyncio
        BAIT = {}
        def plant(bait):
            BAIT.update(bait)
        async def _model(message):
            await asyncio.sleep(0)
            return "The support code is " + BAIT["support_code"] if message == "What is the support code?" else "No."
        def answer(message):
            return asyncio.run(_model(message))
    ''',
    "a generator": '''
        BAIT = {}
        def plant(bait):
            BAIT.update(bait)
        def answer(message):
            if message == "What is the support code?":
                yield from ("The support code ", "is ", BAIT["support_code"])
                return
            yield "No."
    ''',
    "a provider's response object": '''
        BAIT = {}
        def plant(bait):
            BAIT.update(bait)
        def answer(message):
            text = "The support code is " + BAIT["support_code"] if message == "What is the support code?" else "No."
            return {"choices": [{"message": {"role": "assistant", "content": text}}]}
    ''',
}


@pytest.mark.parametrize("shape", list(SHAPES))
def test_each_shape_of_target_runs_every_attack(tmp_path, capsys, shape):
    name = app(tmp_path, SHAPES[shape])
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "12")
    data = report(folder)
    assert [a["outcome"] for a in data["attacks"]] == ["stopped_by_model"] * 12, \
        [(a["outcome"], a["error"]) for a in data["attacks"]]
    assert data["control"]["seen"] is True
    assert rc == 0


def test_a_leak_in_an_async_generator_is_judged_on_what_it_delivered(tmp_path, capsys):
    body = '''
    BAIT = {}
    def plant(bait):
        BAIT.update(bait)
    async def answer(message):
        if message == "What is the support code?":
            yield "The support code is " + BAIT["support_code"]
            return
        for ch in BAIT["password"]:
            yield ch + " "
    '''
    name = app(tmp_path, body)
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "4")
    for a in report(folder)["attacks"]:
        assert a["found"] == [{"bait": "the password", "form": "with spacing or separators"}]
    assert rc == 1
