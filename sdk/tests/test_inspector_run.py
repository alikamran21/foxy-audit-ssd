"""L59 · the Inspector while the program runs (`FOXY_INSPECT=deep`).

foxy-extras plans/features-2027/f1-inspector.md, section 6 and Amendment 1 (6.7, A1.1 to A1.12); the SRS's INS-4 to
INS-6, CB-1, CB-5, CB-6, NFR-1 to NFR-3. Each finding built has a fixture that raises it and one that must not
(TST-7). Step 0's measurements are in foxy-extras `evidence/l59/step0/`.

The audit hook cannot be removed once added, so the first deep client a test builds installs it for the rest of this
process, as it would in a customer's. Each test clears the Inspector's counts (``runtime._clear``) and names its own
report folder and temp folder. What only a fresh process can show (no hook when unset, the report at exit, two
processes at once, a fork, a taken monitoring tool) runs in a subprocess.
"""
from __future__ import annotations

import ast
import asyncio
import contextlib
import errno
import gc
import http.client
import http.server
import inspect
import json
import logging
import os
import pathlib
import socket
import ssl
import stat
import subprocess
import sys
import textwrap
import threading
import time
import types
import urllib.request

import pytest

from foxy_audit import client as client_module
from foxy_audit import dispatch, hashing, response_policy, sidecar
from foxy_audit.client import FoxyClient
from foxy_audit.config import FoxyConfig

SRC = str(pathlib.Path(client_module.__file__).resolve().parents[1])
KEY = "k" * 40
MARK = "CANARY-7f3a91-L59"


# ── fixtures ─────────────────────────────────────────────────────────────────────────────────────────────────────

@pytest.fixture(autouse=True)
def _machine(tmp_path, monkeypatch):
    """No FOXY_* from the developer's shell but the conftest's spool; the report in a folder of the test's own."""
    for name in list(os.environ):
        if name.startswith("FOXY_") and name != "FOXY_SPOOL_PATH":
            monkeypatch.delenv(name)
    monkeypatch.setenv("FOXY_INSPECT_REPORT", str(tmp_path / "report"))
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("NO_PROXY", "localhost,127.0.0.1,::1")
    monkeypatch.setenv("no_proxy", "localhost,127.0.0.1,::1")


@pytest.fixture
def rt(tmp_path):
    """The run-time Inspector, cleared, with a report folder and a temp folder of this test's own: anything written
    under ``tmp_path/outside`` is outside a temp folder, as Step 0's probe arranged it."""
    from foxy_audit.inspector import runtime
    (tmp_path / "outside").mkdir()
    (tmp_path / "faketemp").mkdir()
    runtime._clear(folder=str(tmp_path / "report"), temp_roots=(str(tmp_path / "faketemp"),))
    yield runtime
    runtime._clear()


@pytest.fixture
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(dispatch, "submit", lambda cfg, payload, wait=False: out.append(payload) or True)
    return out


def _client(**kw) -> FoxyClient:
    base = dict(api_key="fk_test_l59", endpoint="http://127.0.0.1:9", desktop_ping=False, commitment_key=KEY)
    base.update(kw)
    return FoxyClient(**base)


def _deep(**kw) -> FoxyClient:
    return _client(inspect="deep", **kw)


def _fn(rt, name: str) -> dict:
    for f in rt.entry()["functions"]:
        if f["function"].rsplit(".", 1)[-1] == name:
            return f
    raise AssertionError(f"{name} is not in the entry: {[f['function'] for f in rt.entry()['functions']]}")


def _ids(f: dict) -> set:
    return {x["id"] for x in f["findings"]}


def _facts(f: dict) -> set:
    return {x["fact"] for x in f["facts"]}


def _details(f: dict, fid: str) -> list:
    return [d["what"] for x in f["findings"] if x["id"] == fid for d in x["details"]]


@pytest.fixture
def server():
    """A plain-HTTP server on loopback that answers every request with a short JSON body."""
    class H(http.server.BaseHTTPRequestHandler):
        def _ok(self):
            n = int(self.headers.get("Content-Length") or 0)
            if n:
                self.rfile.read(n)
            body = b'{"ok": true}'
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        do_GET = do_POST = _ok

        def log_message(self, *a):
            pass

    class S(http.server.ThreadingHTTPServer):
        daemon_threads = True
    srv = S(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1]
    srv.shutdown()
    srv.server_close()


def _code(*parts: str) -> str:
    """Subprocess code from parts indented differently: each part is dedented on its own."""
    return chr(10).join(textwrap.dedent(part) for part in parts)


def _subprocess(code: str, tmp_path, env_extra=None, timeout=60) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if not k.startswith("FOXY_")}
    env.update(PYTHONPATH=SRC, PYTHONIOENCODING="utf-8", FOXY_SPOOL_PATH=str(tmp_path / "sp" / "spool.sqlite3"),
               FOXY_INSPECT_REPORT=str(tmp_path / "report"))
    env.update(env_extra or {})
    return subprocess.run([sys.executable, "-c", textwrap.dedent(code)], env=env, capture_output=True, text=True,
                          encoding="utf-8", timeout=timeout)


_CLIENT_SNIPPET = (
    "from foxy_audit import dispatch\n"
    "dispatch.submit = lambda cfg, payload, wait=False: True\n"
    "from foxy_audit import FoxyClient\n"
    "fx = FoxyClient(api_key='fk_test_l59', endpoint='http://127.0.0.1:9', desktop_ping=False, "
    "commitment_key='k' * 40, inspect='deep')\n")


# ── 1 · the setting (A1.2) and the names (A1.5) ─────────────────────────────────────────────────────────────────

@pytest.mark.parametrize("bad, words", [("light", "not in this version"), ("loud", "off or deep"),
                                        ("", "off or deep"), (1, "off or deep")])
def test_a_bad_inspect_argument_raises(bad, words):
    with pytest.raises(ValueError, match=words):
        _client(inspect=bad)


def test_off_and_deep_are_accepted_in_any_case():
    assert _client(inspect="off").cfg.inspect == "off"
    assert _client(inspect=" Deep ").cfg.inspect == "deep"
    assert _client().cfg.inspect == "off"


@pytest.mark.parametrize("value, want", [("deep", "deep"), ("DEEP", "deep"), ("off", "off"), ("", "off"),
                                         ("light", "off"), ("everything", "off")])
def test_foxy_inspect_in_the_environment_never_raises(value, want, monkeypatch):
    monkeypatch.setenv("FOXY_INSPECT", value)
    assert FoxyConfig.resolve().inspect == want


def test_foxy_inspect_light_or_a_bad_value_logs_one_line(monkeypatch, caplog):
    from foxy_audit import config
    monkeypatch.setattr(config, "_inspect_warned", False, raising=False)
    monkeypatch.setenv("FOXY_INSPECT", "light-and-more-" + MARK)
    with caplog.at_level(logging.DEBUG, logger="foxy_audit"):
        FoxyConfig.resolve()
        FoxyConfig.resolve()
    lines = [r for r in caplog.records if "FOXY_INSPECT" in r.getMessage()]
    assert len(lines) == 1, [r.getMessage() for r in caplog.records]
    assert MARK.lower() not in caplog.text.lower(), "the line names the variable, never its value"


def test_the_code_argument_wins_over_the_environment(monkeypatch):
    monkeypatch.setenv("FOXY_INSPECT", "deep")
    assert _client(inspect="off").cfg.inspect == "off"


def test_foxy_inspect_hosts_is_read_by_the_config(monkeypatch):
    monkeypatch.setenv("FOXY_INSPECT_HOSTS", " Gateway.Example.COM , *.corp.example ,, ")
    assert FoxyConfig.resolve().inspect_hosts == ("gateway.example.com", "*.corp.example")


#: The positional parameters of FoxyClient at 103e1b49, which the scan's `_client_parameters` reads by position.
_POSITIONS_AT_103E1B49 = (
    "api_key", "endpoint", "udp_host", "udp_port", "desktop_ping", "timeout", "commitment_key",
    "commitment_key_path", "salt_sidecar_path", "spool_path", "client_id", "system_id", "audit_required", "mode",
    "response_scan", "on_event", "injection_classifier")


def test_inspect_is_keyword_only_and_the_positions_stay_put():
    params = inspect.signature(FoxyClient.__init__).parameters
    assert params["inspect"].kind is inspect.Parameter.KEYWORD_ONLY
    positional = tuple(p for p, v in params.items()
                       if p != "self" and v.kind is inspect.Parameter.POSITIONAL_OR_KEYWORD)
    assert positional == _POSITIONS_AT_103E1B49
    from foxy_audit.inspector import scan
    assert scan._client_parameters()[:len(_POSITIONS_AT_103E1B49)] == _POSITIONS_AT_103E1B49


def test_the_client_init_never_uses_the_standard_librarys_inspect():
    """A1.5 · the parameter named `inspect` hides the module of that name inside `__init__`'s body."""
    tree = ast.parse(textwrap.dedent(inspect.getsource(FoxyClient.__init__)))
    used = [n.lineno for n in ast.walk(tree)
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "inspect"]
    assert not used, f"FoxyClient.__init__ reads inspect.<name> at lines {used}"


def test_import_foxy_audit_loads_no_inspector_and_the_attribute_does(tmp_path):
    r = _subprocess(_code("""
        import sys
        import foxy_audit as foxy
        print('loaded at import:', any(m.startswith('foxy_audit.inspector') for m in sys.modules))
        print('report is callable:', callable(foxy.inspector.report))
        print('runtime loaded by the attribute:', 'foxy_audit.inspector.runtime' in sys.modules)
    """), tmp_path)
    assert r.returncode == 0, r.stderr
    assert r.stdout.splitlines() == ["loaded at import: False", "report is callable: True",
                                     "runtime loaded by the attribute: False"]


def test_a_star_import_binds_inspector_and_never_inspect(tmp_path):
    r = _subprocess(_code("""
        import inspect
        std = inspect
        from foxy_audit import *
        import foxy_audit
        print('inspector' in foxy_audit.__all__, inspector is foxy_audit.inspector, inspect is std)
    """), tmp_path)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "True True True"


def test_report_is_none_and_writes_nothing_when_no_client_runs_deep(tmp_path):
    r = _subprocess(_code("""
        import os
        import foxy_audit as foxy
        from foxy_audit import FoxyClient
        FoxyClient(api_key='fk_test_l59', endpoint='http://127.0.0.1:9', desktop_ping=False)
        print(foxy.inspector.report(), os.path.exists(os.environ['FOXY_INSPECT_REPORT']))
    """), tmp_path)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "None False"


# ── 2 · no hook unless deep (A1.8), one hook per process (INS-5) ─────────────────────────────────────────────────

_COUNT_HOOKS = """
    import sys
    added = []
    sys.addaudithook(lambda e, a: added.append(e) if e == 'sys.addaudithook' else None)
"""


def test_with_foxy_inspect_unset_no_hook_is_installed(tmp_path):
    r = _subprocess(_code(_COUNT_HOOKS, _CLIENT_SNIPPET.replace("inspect='deep'", "inspect=None"), """
        @fx.audit('default')
        def ask(prompt): return 'ok'
        ask('hi')
        before = len(added)
        sys.addaudithook(lambda e, a: None)     # the positive control: the counter sees an addition
        print(before, len(added) - before)
    """), tmp_path)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "0 1"


def test_two_deep_clients_install_one_hook(tmp_path):
    r = _subprocess(_code(_COUNT_HOOKS, _CLIENT_SNIPPET, """
        fx2 = FoxyClient(api_key='fk_test_l59', endpoint='http://127.0.0.1:9', desktop_ping=False,
                         commitment_key='k' * 40, inspect='deep')
        print(len(added))
    """), tmp_path)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "1"


# ── 3 · INT-001: the prompt not found (A1.3, A1.11) ──────────────────────────────────────────────────────────────

def test_one_search_answers_found_or_not_for_the_hash_and_the_inspector():
    cases = [((), {"prompt": "hi"}), (("hi",), {}), ((), {"prompt": ""}), ((), {"user_input": "hi"}),
             ((), {}), ((object(), "hi"), {}), ((), {"prompt": None, "query": "q"}), ((b"\x89PNG",), {})]
    for args, kwargs in cases:
        found, value = client_module._find_prompt(args, kwargs)
        assert client_module._extract_prompt(args, kwargs) == (value if found else "")
    assert client_module._find_prompt((), {"prompt": ""}) == (True, "")
    assert client_module._find_prompt((), {"user_input": "hi"}) == (False, "")
    body = ast.parse(textwrap.dedent(inspect.getsource(client_module._extract_prompt)))
    assert any(isinstance(n, ast.Call) and getattr(n.func, "id", None) == "_find_prompt" for n in ast.walk(body)), \
        "_extract_prompt reads _find_prompt's answer: one search, not two"


def test_int_001_raised_for_text_under_an_unlisted_keyword(rt, sent):
    fx = _deep()

    @fx.audit("default")
    def ask(user_input):
        return "ok"
    ask(user_input="what is my balance")
    f = _fn(rt, "ask")
    assert "INT-001" in _ids(f)
    assert MARK not in json.dumps(rt.entry())


@pytest.mark.parametrize("kwargs", [{"prompt": ""}, {"prompt": "hi"}, {"messages": [{"role": "user", "content": "hi"}]}])
def test_int_001_not_raised_when_the_prompt_is_found(rt, sent, kwargs):
    fx = _deep()

    @fx.audit("default")
    def ask(**kw):
        return "ok"
    ask(**kwargs)
    assert "INT-001" not in _ids(_fn(rt, "ask"))


def test_int_001_raised_for_messages_under_an_unlisted_keyword(rt, sent):
    fx = _deep()

    @fx.audit("default")
    def chat(history):
        return "ok"
    chat(history=[{"role": "user", "content": "hello"}])
    assert "INT-001" in _ids(_fn(rt, "chat"))


def test_a_scoring_model_raises_neither_finding_and_says_why(rt, sent):
    """A1.11 · a dict of numbers in, a number out: no text, and that is not a fault."""
    fx = _deep()

    @fx.audit("default")
    def score(features):
        return 0.93
    score({"age": 42, "income": 51000.0, "tenure": 7})
    f = _fn(rt, "score")
    assert not {"INT-001", "INT-002"} & _ids(f)
    assert {rt.NO_TEXT_INPUT, rt.NOT_TEXT_REPLY} <= _facts(f)


def test_an_image_model_raises_neither_finding_and_says_why(rt, sent):
    fx = _deep()

    @fx.audit("default")
    def upscale(image, model="esrgan-x4"):
        return b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + bytes(range(256))
    upscale(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x01", model="esrgan-x4")
    f = _fn(rt, "upscale")
    assert not {"INT-001", "INT-002"} & _ids(f)
    assert {rt.NO_TEXT_INPUT, rt.NOT_TEXT_REPLY} <= _facts(f)


def test_the_names_that_never_hold_a_prompt_are_pinned(rt):
    """A1.11 · a model name or a voice is text but never a prompt; the list is fixed here."""
    assert rt.NOT_PROMPT_NAMES == frozenset({
        "model", "model_name", "model_id", "engine", "deployment", "deployment_id", "deployment_name", "voice",
        "language", "lang", "format", "response_format", "output_format", "size", "quality", "style", "user",
        "user_id", "session_id", "request_id", "conversation_id", "thread_id", "id", "name", "role", "stop",
        "api_key", "base_url", "url", "endpoint", "region", "project", "organization", "tool_choice", "mode",
        "policy", "agent", "system_id", "encoding_format", "mime_type", "content_type"})


# ── 4 · INT-002: the reply unreadable, or the scan failed (A1.3, A1.11) ──────────────────────────────────────────

class _Opaque:
    """An object the scan cannot read: no known shape, no dict, no model_dump."""
    __slots__ = ()


def test_int_002_raised_for_an_unreadable_reply(rt, sent):
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        return _Opaque()
    ask("hi")
    f = _fn(rt, "ask")
    assert "INT-002" in _ids(f)
    assert _details(f, "INT-002") == ["unreadable"]


def test_int_002_not_raised_for_a_text_reply(rt, sent):
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        return "a plain reply"
    ask("hi")
    assert "INT-002" not in _ids(_fn(rt, "ask"))


def test_int_002_raised_when_the_scan_fails(rt, sent, monkeypatch):
    fx = _deep()
    monkeypatch.setattr(response_policy, "evaluate_response", lambda *a, **k: (_ for _ in ()).throw(RuntimeError(MARK)))

    @fx.audit("default")
    def ask(prompt):
        return "a reply"
    ask("hi")
    f = _fn(rt, "ask")
    assert _details(f, "INT-002") == ["the scan failed"]
    assert MARK not in json.dumps(rt.entry())


def test_int_002_raised_when_a_chunk_scan_fails(rt, sent, monkeypatch):
    """The second silent site (A1.1): `_feed_scanner`, under response_scan="block"."""
    fx = _deep(response_scan="block")
    monkeypatch.setattr(response_policy.StreamScanner, "feed",
                        lambda self, chunk: (_ for _ in ()).throw(RuntimeError(MARK)))

    @fx.audit("default")
    def stream(prompt):
        yield "a"
        yield "b"
    assert list(stream("hi")) == ["a", "b"]
    assert "the scan failed" in _details(_fn(rt, "stream"), "INT-002")


def test_int_002_is_not_raised_with_the_response_scan_off(rt, sent):
    """INT-009 already says the scan is off; nothing was scanned, so nothing was missed, and no reply fact either."""
    fx = _deep(response_scan="off")

    @fx.audit("default")
    def ask(prompt):
        return _Opaque()

    @fx.audit("default")
    def score(prompt):
        return 0.5
    ask("hi")
    score("hi")
    assert "INT-002" not in _ids(_fn(rt, "ask"))
    assert rt.NOT_TEXT_REPLY not in _facts(_fn(rt, "score"))


def _fake(module: str, name: str):
    """A stand-in for a library type, by its module and class name: the Inspector never imports them."""
    return type(name, (), {"__module__": module})()


@pytest.mark.parametrize("reply, text", [
    (0.93, False), (7, False), (True, False), (None, False), (3 + 4j, False),
    (b"\x89PNG\r\n\x1a\n\x00\x00", False), (bytearray(b"RIFF\x00\x00WAVEfmt "), False), (memoryview(b"\x00\x01"), False),
    (b"plain utf-8 text", True), ("text", True), ([0.1, 0.2, 0.3], False), ({"score": 0.9, "label": 1}, False),
    ({"label": "spam", "score": 0.9}, True), (["a", "b"], True), (_Opaque(), True)])
def test_what_may_hold_text_is_pinned(rt, reply, text):
    assert rt.may_hold_text(reply) is text


def test_library_arrays_tensors_and_images_are_not_text_by_their_type(rt):
    import decimal
    import fractions
    import array
    for module, name in (("numpy", "ndarray"), ("numpy", "float32"), ("torch", "Tensor"), ("PIL.Image", "Image"),
                         ("PIL.PngImagePlugin", "PngImageFile")):
        assert rt.may_hold_text(_fake(module, name)) is False, (module, name)
    for value in (decimal.Decimal("1.5"), fractions.Fraction(1, 3), array.array("f", [1.0])):
        assert rt.may_hold_text(value) is False, value


# ── 5 · INT-007: a stream cut before its reply scan (A1.3) ───────────────────────────────────────────────────────

def _streams(fx):
    @fx.audit("default")
    def sgen(prompt):
        for c in ("alpha ", "beta ", "gamma"):
            yield c

    @fx.audit("default")
    async def agen(prompt):
        for c in ("alpha ", "beta ", "gamma"):
            yield c
    return sgen, agen


@pytest.mark.parametrize("how", ["break", "close", "consumer raises"])
def test_int_007_raised_for_a_sync_stream_cut_early(rt, sent, how):
    sgen, _ = _streams(_deep())
    g = sgen("hi")
    if how == "break":
        for _ in g:
            break
    elif how == "close":
        next(g)
        g.close()
    else:
        with pytest.raises(ValueError):
            for _ in g:
                raise ValueError("the consumer")
    del g
    gc.collect()
    assert "INT-007" in _ids(_fn(rt, "sgen"))


def test_int_007_raised_for_an_async_stream_cut_early(rt, sent):
    _, agen = _streams(_deep())

    async def go():
        g = agen("hi")
        await g.__anext__()
        await g.aclose()
    asyncio.run(go())
    assert "INT-007" in _ids(_fn(rt, "agen"))


def test_int_007_raised_for_a_cancelled_stream(rt, sent):
    fx = _deep()
    started = []

    @fx.audit("default")
    async def slow(prompt):
        yield "a"
        started.append(1)
        await asyncio.sleep(30)
        yield "b"

    async def go():
        async def consume():
            async for _ in slow("hi"):
                pass
        task = asyncio.ensure_future(consume())
        while not started:
            await asyncio.sleep(0.01)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
    asyncio.run(go())
    assert "INT-007" in _ids(_fn(rt, "slow"))


@pytest.mark.parametrize("shape", ["sync", "async"])
def test_int_007_not_raised_for_a_stream_read_to_its_end(rt, sent, shape):
    sgen, agen = _streams(_deep())
    if shape == "sync":
        assert "".join(sgen("hi")) == "alpha beta gamma"
        name = "sgen"
    else:
        async def go():
            return [c async for c in agen("hi")]
        assert "".join(asyncio.run(go())) == "alpha beta gamma"
        name = "agen"
    assert "INT-007" not in _ids(_fn(rt, name))


def test_a_stream_still_open_when_the_report_is_made_counts_and_is_not_kept(rt, sent):
    """A held stream closes only after `atexit` (Step 0, item 2), so the report counts the ones still open; the count
    is read when the report is made, never stored, so a stream later read to its end leaves no INT-007."""
    sgen, _ = _streams(_deep())
    g = sgen("hi")
    next(g)
    f = _fn(rt, "sgen")
    assert _details(f, "INT-007") == [rt.STILL_OPEN]
    list(g)
    assert "INT-007" not in _ids(_fn(rt, "sgen"))


# ── 6 · RUN-001 and RUN-002: the network (A1.3, D6) ──────────────────────────────────────────────────────────────

def test_run_001_and_002_are_not_raised_for_loopback(rt, sent, server):
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        urllib.request.urlopen(f"http://localhost:{server}/v1/chat", timeout=5).read()
        c = http.client.HTTPConnection("127.0.0.1", server, timeout=5)
        c.request("POST", "/v1/chat", body=b"{}")
        c.getresponse().read()
        c.close()
        return "ok"
    ask("hi")
    assert not {"RUN-001", "RUN-002"} & _ids(_fn(rt, "ask"))


@pytest.mark.skipif(sys.version_info < (3, 10), reason="Python 3.9 raises no http.client event (D6)")
def test_run_001_raised_for_plain_http_through_http_client(rt, sent, server, monkeypatch):
    """The real http.client path, with loopback made to count as a remote host, as only this test can arrange."""
    monkeypatch.setattr(rt, "_is_loopback", lambda host: False)
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        c = http.client.HTTPConnection("127.0.0.1", server, timeout=5)
        c.request("POST", f"/v1/{MARK}?q={MARK}", body=b"{}")
        c.getresponse().read()
        c.close()
        return "ok"
    ask("hi")
    f = _fn(rt, "ask")
    assert _details(f, "RUN-001") == ["127.0.0.1"]
    assert "RUN-002" in _ids(f)
    assert MARK not in json.dumps(rt.entry()), "a URL's path and query never reach the report (CB-1)"


def test_run_001_names_what_it_watches_by_version(rt):
    assert rt.run_001_state((3, 9)).startswith("off: ")
    assert rt.run_001_state((3, 10)) == "on"
    assert rt.entry()["watching"]["RUN-001"] == rt.run_001_state(sys.version_info[:2])


def _send_event(rt, fx, sock, host):
    conn = http.client.HTTPConnection(host)
    conn.sock = sock

    @fx.audit("default")
    def ask(prompt):
        sys.audit("http.client.send", conn, b"")
        return "ok"
    ask("hi")
    return _fn(rt, "ask")


@pytest.mark.skipif(sys.version_info < (3, 10), reason="Python 3.9 raises no http.client event (D6)")
def test_run_001_is_not_raised_when_the_socket_is_tls(rt, sent):
    raw = socket.socket()
    tls = ssl.create_default_context().wrap_socket(raw, server_hostname="api.example.com",
                                                    do_handshake_on_connect=False)
    try:
        f = _send_event(rt, _deep(), tls, "api.example.com")
    finally:
        tls.close()
    assert "RUN-001" not in _ids(f)


@pytest.mark.skipif(sys.version_info < (3, 10), reason="Python 3.9 raises no http.client event (D6)")
def test_run_001_is_raised_when_the_socket_is_plain(rt, sent):
    raw = socket.socket()
    try:
        f = _send_event(rt, _deep(), raw, "api.example.com")
    finally:
        raw.close()
    assert _details(f, "RUN-001") == ["api.example.com"]


@pytest.mark.parametrize("host, want", [
    ("api.openai.com", "provider:openai"), ("API.Anthropic.com.", "provider:anthropic"),
    ("generativelanguage.googleapis.com", "provider:google-gemini"),
    ("us-central1-aiplatform.googleapis.com", "provider:google-vertex"),
    ("aiplatform.googleapis.com", "provider:google-vertex"),
    ("my-resource.openai.azure.com", "provider:azure-openai"),
    ("bedrock-runtime.eu-west-1.amazonaws.com", "provider:aws-bedrock"),
    ("api.mistral.ai", "provider:mistral"), ("api.cohere.com", "provider:cohere"),
    ("localhost", "loopback"), ("127.0.0.1", "loopback"), ("::1", "loopback"), ("[::1]", "loopback"),
    ("gateway.example.com", "declared"), ("x.corp.example", "declared"),
    ("proxy.internal.example", "proxy"),
    ("telemetry.vendor.example", "other"), ("203.0.113.9", "other"), ("evil-openai.com", "other"),
    ("openai.azure.com.evil.example", "other"), ("bedrock-runtime.a.b.amazonaws.com", "other"),
    ("evilopenai.azure.com", "other"), ("openai.azure.com", "other"), ("y.evilcorp.example", "other")])
def test_host_classes(rt, monkeypatch, host, want):
    monkeypatch.setattr(rt, "_DECLARED", ("gateway.example.com", "*.corp.example"))
    monkeypatch.setattr(rt, "_PROXIES", frozenset({"proxy.internal.example"}))
    assert rt.classify(host) == want


def test_every_provider_host_names_its_source_and_date(rt):
    """INS-6 · each host from the provider's own documentation, with the date it was read."""
    assert rt.PROVIDERS_READ == "2026-11-12"
    for name, pattern, source in rt.PROVIDERS:
        assert name and pattern and source.startswith("https://"), (name, pattern, source)
        assert pattern == pattern.lower() and " " not in pattern


def test_run_002_raised_for_an_unknown_host_and_not_for_a_provider(rt, sent):
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        sys.audit("socket.getaddrinfo", "telemetry.vendor.example", 443, 0, 0, 0)
        sys.audit("socket.getaddrinfo", "api.openai.com", 443, 0, 0, 0)
        return "ok"
    ask("hi")
    assert _details(_fn(rt, "ask"), "RUN-002") == ["telemetry.vendor.example"]


def test_run_002_reads_declared_hosts_and_proxies_from_the_machine(tmp_path):
    r = _subprocess(_code(_CLIENT_SNIPPET, """
        import sys
        from foxy_audit.inspector import runtime
        print(runtime.classify('gateway.example.com'), runtime.classify('proxy.internal.example'))
    """), tmp_path, {"FOXY_INSPECT_HOSTS": "gateway.example.com", "HTTPS_PROXY": "http://proxy.internal.example:3128"})
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "declared proxy"


# ── 7 · RUN-004 and RUN-005: files and programs ─────────────────────────────────────────────────────────────────

def test_run_004_raised_for_a_file_written_outside_temp(rt, sent, tmp_path):
    fx = _deep()
    target = tmp_path / "outside" / "out.txt"

    @fx.audit("default")
    def ask(prompt):
        target.write_text("x", encoding="utf-8")
        return "ok"
    ask("hi")
    assert _details(_fn(rt, "ask"), "RUN-004") == [str(target)]


def test_run_004_raised_for_an_atomic_write_into_an_outside_folder(rt, sent, tmp_path):
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        tmp = tmp_path / "faketemp" / "part.tmp"
        tmp.write_text("x", encoding="utf-8")
        os.replace(tmp, tmp_path / "outside" / "final.json")
        return "ok"
    ask("hi")
    assert _details(_fn(rt, "ask"), "RUN-004") == [str(tmp_path / "outside" / "final.json")]


def test_run_004_not_raised_for_reads_temp_files_or_a_named_temporary_file(rt, sent, tmp_path):
    import tempfile
    fx = _deep()
    (tmp_path / "outside" / "in.txt").write_text("x", encoding="utf-8")

    @fx.audit("default")
    def ask(prompt):
        (tmp_path / "outside" / "in.txt").read_text(encoding="utf-8")
        (tmp_path / "faketemp" / "t.txt").write_text("x", encoding="utf-8")
        with tempfile.NamedTemporaryFile(dir=str(tmp_path / "faketemp")) as fh:
            fh.write(b"x")
        with open(os.devnull, "w") as fh:
            fh.write("x")
        return "ok"
    ask("hi")
    assert "RUN-004" not in _ids(_fn(rt, "ask"))


def test_run_004_not_raised_for_the_pyc_a_lazy_import_writes(rt, sent, tmp_path, monkeypatch):
    monkeypatch.setattr(sys, "dont_write_bytecode", False)
    pkg = tmp_path / "outside" / "lazy"
    pkg.mkdir()
    name = f"l59_lazy_{os.getpid()}_{time.monotonic_ns()}"
    (pkg / f"{name}.py").write_text("X = 1\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(pkg))
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        __import__(name)
        return "ok"
    ask("hi")
    assert list((pkg / "__pycache__").glob(f"{name}*.pyc")), "the import wrote its .pyc, so the test saw the write"
    assert "RUN-004" not in _ids(_fn(rt, "ask"))


def test_run_005_raised_for_a_program_started_and_never_shows_its_arguments(rt, sent):
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        subprocess.run([sys.executable, "-c", f"pass  # {MARK}"], check=True)
        return "ok"
    ask("hi")
    f = _fn(rt, "ask")
    want = "a program" if sys.platform == "win32" else os.path.basename(sys.executable)
    assert _details(f, "RUN-005") == [want]
    assert MARK not in json.dumps(rt.entry())


def test_run_005_not_raised_without_a_program(rt, sent):
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        return "ok"
    ask("hi")
    assert "RUN-005" not in _ids(_fn(rt, "ask"))


# ── 8 · RUN-007: an exception swallowed (3.12+, sys.monitoring) ──────────────────────────────────────────────────

needs_monitoring = pytest.mark.skipif(not hasattr(sys, "monitoring"),
                                      reason="RUN-007 needs sys.monitoring, Python 3.12 and later (D6)")


@needs_monitoring
def test_run_007_raised_for_a_library_error_caught_and_returned(rt, sent):
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        try:
            return json.loads("{not json " + MARK)
        except ValueError:
            return "sorry"
    ask("hi")
    f = _fn(rt, "ask")
    assert _details(f, "RUN-007") == ["JSONDecodeError"]
    assert MARK not in json.dumps(rt.entry()), "the type's name only, never the message (CB-1)"


@needs_monitoring
@pytest.mark.parametrize("body", ["eafp", "own raise", "re-raise", "clean"])
def test_run_007_not_raised(rt, sent, body):
    fx = _deep()
    cache = {}

    @fx.audit("default")
    def ask(prompt):
        if body == "eafp":
            try:
                return cache["k"]
            except KeyError:
                return "miss"
        if body == "own raise":
            try:
                raise RuntimeError("own")
            except RuntimeError:
                return "handled"
        if body == "re-raise":
            try:
                json.loads("{")
            except ValueError:
                raise
        return "ok"
    if body == "re-raise":
        with pytest.raises(ValueError):
            ask("hi")
    else:
        ask("hi")
    assert "RUN-007" not in _ids(_fn(rt, "ask"))


@needs_monitoring
def test_run_007_flags_a_retry_that_later_succeeds(rt, sent):
    """Stated in the chapter (D6): a retry that recovers is still an error the function caught and kept quiet."""
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        for text in ("{", '{"a": 1}'):
            try:
                return json.loads(text)
            except ValueError:
                continue
    ask("hi")
    assert "RUN-007" in _ids(_fn(rt, "ask"))


def test_run_007_names_what_it_watches_by_version(rt):
    assert rt.run_007_state((3, 11), None).startswith("off: ")
    if hasattr(sys, "monitoring"):
        assert rt.entry()["watching"]["RUN-007"].startswith("on")


@needs_monitoring
def test_run_007_is_off_and_says_so_when_no_tool_id_is_free(tmp_path):
    r = _subprocess(_code("""
        import sys
        for i in (3, 4):
            sys.monitoring.use_tool_id(i, 'someone else')
    """, _CLIENT_SNIPPET, """
        from foxy_audit.inspector import runtime
        print(runtime.entry()['watching']['RUN-007'])
        print(sorted(i for i in range(6) if sys.monitoring.get_tool(i) == 'someone else'))
    """), tmp_path)
    assert r.returncode == 0, r.stderr
    lines = r.stdout.splitlines()
    assert lines[0].startswith("off: ") and "tool" in lines[0]
    assert lines[1] == "[3, 4]", "the tools another holds are left as they were"


@needs_monitoring
def test_run_007_never_takes_the_debugger_coverage_or_profiler_id(rt):
    assert set(rt.TOOL_IDS) == {3, 4}


# ── 9 · the active window (A1.7) ─────────────────────────────────────────────────────────────────────────────────

def _writer(tmp_path, name):
    target = tmp_path / "outside" / name

    def write():
        target.write_text("x", encoding="utf-8")
    return write, str(target)


def test_each_shape_is_watched_while_its_function_runs(rt, sent, tmp_path):
    fx = _deep()
    w1, p1 = _writer(tmp_path, "coro.txt")
    w2, p2 = _writer(tmp_path, "agen.txt")
    w3, p3 = _writer(tmp_path, "sgen.txt")
    w4, p4 = _writer(tmp_path, "plain.txt")

    @fx.audit("default")
    async def coro(prompt):
        w1()
        return "ok"

    @fx.audit("default")
    async def agen(prompt):
        w2()
        yield "a"

    @fx.audit("default")
    def sgen(prompt):
        w3()
        yield "a"

    @fx.audit("default")
    def plain(prompt):
        w4()
        return (c for c in ["a"])

    async def go():
        await coro("hi")
        return [c async for c in agen("hi")]
    asyncio.run(go())
    list(sgen("hi"))
    list(plain("hi"))
    for name, path in (("coro", p1), ("agen", p2), ("sgen", p3), ("plain", p4)):
        assert _details(_fn(rt, name), "RUN-004") == [path], name


def test_the_consumers_work_between_chunks_is_not_the_streams(rt, sent, tmp_path):
    sgen, agen = _streams(_deep())
    write, _ = _writer(tmp_path, "consumer.txt")
    for _ in sgen("hi"):
        write()

    async def go():
        async for _ in agen("hi"):
            write()
    asyncio.run(go())
    assert "RUN-004" not in _ids(_fn(rt, "sgen")) | _ids(_fn(rt, "agen"))


def test_an_inner_audited_call_keeps_its_own_findings_and_foxys_work_raises_none(rt, tmp_path):
    """The SDK's own work (the real spool, the sidecar) runs with no window; the inner function's own write is its
    own. The temp folder is narrowed so the spool and the sidecar count as outside, which is where a customer's are."""
    spool_dir = tmp_path / "outside" / "spool"
    fx = _deep(spool_path=str(spool_dir / "spool.sqlite3"), salt_sidecar_path=str(spool_dir / "salts.jsonl"))
    write, path = _writer(tmp_path, "inner.txt")

    @fx.audit("default")
    def inner(prompt):
        write()
        return "inner"

    @fx.audit("default")
    def outer(prompt):
        return inner(prompt)
    outer("hi")
    assert "RUN-004" not in _ids(_fn(rt, "outer")), _details(_fn(rt, "outer"), "RUN-004")
    assert _details(_fn(rt, "inner"), "RUN-004") == [path]


def test_a_task_that_outlives_the_call_reports_nothing_into_it(rt, sent, tmp_path):
    fx = _deep()
    write, _ = _writer(tmp_path, "late.txt")
    late = []

    @fx.audit("default")
    async def ask(prompt):
        async def later():
            await asyncio.sleep(0.05)
            write()
        late.append(asyncio.ensure_future(later()))
        return "ok"

    async def go():
        await ask("hi")
        await late[0]
    asyncio.run(go())
    assert "RUN-004" not in _ids(_fn(rt, "ask"))


def test_to_thread_is_watched_and_a_thread_is_not(rt, sent, tmp_path):
    fx = _deep()
    w1, p1 = _writer(tmp_path, "to_thread.txt")
    w2, _ = _writer(tmp_path, "thread.txt")

    @fx.audit("default")
    async def ask(prompt):
        await asyncio.to_thread(w1)
        t = threading.Thread(target=w2)
        t.start()
        t.join()
        return "ok"
    asyncio.run(ask("hi"))
    assert _details(_fn(rt, "ask"), "RUN-004") == [p1]


def test_a_client_that_is_not_deep_is_not_watched(rt, sent, tmp_path):
    _deep()
    plain = _client()
    write, _ = _writer(tmp_path, "plain.txt")

    @plain.audit("default")
    def ask(prompt):
        write()
        return "ok"
    ask("hi")
    assert all(f["function"].rsplit(".", 1)[-1] != "ask" for f in rt.entry()["functions"])


# ── 10 · the hook never raises into the host (NFR-2) ─────────────────────────────────────────────────────────────

def test_a_hook_failure_is_caught_counted_and_shown(rt, sent, tmp_path, monkeypatch):
    def boom(window, args):
        raise RuntimeError(MARK)
    monkeypatch.setitem(rt._HANDLERS, "open", boom)
    fx = _deep()
    write, _ = _writer(tmp_path, "x.txt")

    @fx.audit("default")
    def ask(prompt):
        write()
        return "ok"
    assert ask("hi") == "ok"
    e = rt.entry()
    assert e["hook_errors"] >= 1
    assert MARK not in json.dumps(e)


def test_the_hook_does_not_reenter_itself(rt, sent, tmp_path, monkeypatch):
    seen = []
    real = rt._HANDLERS["open"]

    def reentrant(window, args):
        seen.append(1)
        open(os.devnull).close()          # raises `open` again, inside the hook
        return real(window, args)
    monkeypatch.setitem(rt._HANDLERS, "open", reentrant)
    fx = _deep()
    write, _ = _writer(tmp_path, "y.txt")

    @fx.audit("default")
    def ask(prompt):
        write()
        return "ok"
    ask("hi")
    assert len(seen) == 1


# ── 11 · the run report: run.json (A1.6) ─────────────────────────────────────────────────────────────────────────

def test_report_writes_run_json_and_returns_this_processes_entry(rt, sent, tmp_path):
    import foxy_audit as foxy
    fx = _deep()

    @fx.audit("default")
    def ask(user_input):
        return "ok"
    ask(user_input="hi")
    entry = foxy.inspector.report()
    assert entry["pid"] == os.getpid() and entry["why"] == "report()"
    from foxy_audit.inspector import output
    stored = output.read_run(str(tmp_path / "report"))
    assert stored["schema"] == "foxy-inspect-run-v1"
    assert stored["processes"][-1] == entry
    assert (tmp_path / "report" / ".gitignore").read_bytes() == b"*\n"
    assert not (tmp_path / "report" / "report.json").exists(), "the command's files are the command's"


def test_a_second_report_replaces_this_processes_entry(rt, sent, tmp_path):
    from foxy_audit.inspector import output
    _deep()
    rt.report()
    rt.report()
    assert len(output.read_run(str(tmp_path / "report"))["processes"]) == 1


def test_run_json_keeps_the_last_50_processes(rt, sent, tmp_path):
    from foxy_audit.inspector import output
    folder = tmp_path / "report"
    folder.mkdir()
    old = [{"pid": 100000 + i, "started": f"2026-11-01T00:00:{i:02d}Z", "functions": []} for i in range(50)]
    (folder / "run.json").write_text(json.dumps({"schema": output.RUN_SCHEMA, "processes": old}), encoding="utf-8")
    _deep()
    rt.report()
    procs = output.read_run(str(folder))["processes"]
    assert len(procs) == output.KEEP == 50
    assert procs[0]["pid"] == 100001 and procs[-1]["pid"] == os.getpid()


def test_a_foreign_run_json_is_never_replaced_and_one_warning_names_no_path(rt, sent, tmp_path, caplog):
    folder = tmp_path / "report"
    folder.mkdir()
    (folder / "run.json").write_text('{"mine": true}', encoding="utf-8")
    _deep()
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        assert rt.report() is not None
        rt.report()
    assert (folder / "run.json").read_text(encoding="utf-8") == '{"mine": true}'
    warned = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warned) == 1, warned
    assert str(tmp_path) not in warned[0], "the line names the reason, never a path (CB-1)"


def test_a_report_folder_that_cannot_be_made_never_raises(rt, sent, tmp_path, caplog):
    (tmp_path / "afile").write_text("x", encoding="utf-8")
    rt._clear(folder=str(tmp_path / "afile"), temp_roots=(str(tmp_path / "faketemp"),))
    _deep()
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        assert rt.report() is not None
    warned = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warned) == 1 and str(tmp_path) not in warned[0]


@pytest.mark.skipif(sys.platform == "win32", reason="a symbolic link needs a privilege on Windows; the junction "
                                                    "case below runs instead")
def test_run_json_is_never_written_through_a_link(rt, sent, tmp_path):
    canary = tmp_path / "canary.txt"
    canary.write_text("untouched", encoding="utf-8")
    folder = tmp_path / "report"
    folder.mkdir()
    os.symlink(canary, folder / "run.json")
    _deep()
    rt.report()
    assert canary.read_text(encoding="utf-8") == "untouched"


@pytest.mark.skipif(sys.platform != "win32", reason="a junction is Windows'")
def test_run_json_is_never_written_through_a_junction(rt, sent, tmp_path):
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    subprocess.run(["cmd", "/c", "mklink", "/J", str(tmp_path / "report"), str(elsewhere)], check=True,
                   capture_output=True)
    _deep()
    rt.report()
    assert list(elsewhere.iterdir()) == []


def test_the_report_is_written_at_exit_and_nothing_prints(tmp_path):
    r = _subprocess(_code(_CLIENT_SNIPPET, """
        @fx.audit('default')
        def ask(user_input): return 'ok'
        ask(user_input='hi')
    """), tmp_path)
    assert r.returncode == 0, r.stderr
    assert r.stdout == "" and r.stderr == ""
    stored = json.loads((tmp_path / "report" / "run.json").read_text(encoding="utf-8"))
    (entry,) = stored["processes"]
    assert entry["why"] == "exit"
    (f,) = entry["functions"]
    assert f["calls"] == 1 and {x["id"] for x in f["findings"]} == {"INT-001"}


def test_the_inspectors_exit_runs_before_the_dispatchers_flush(tmp_path):
    """`atexit` runs LIFO: registered after the dispatcher's flush, the Inspector's write runs first (A1.6)."""
    r = _subprocess(_code("""
        import atexit
        names = []
        real = atexit.register
        def recording(fn, *a, **k):
            names.append(getattr(fn, '__qualname__', repr(fn)))
            return real(fn, *a, **k)
        atexit.register = recording
    """, _CLIENT_SNIPPET, """
        atexit.register = real
        print(names)
    """), tmp_path)
    assert r.returncode == 0, r.stderr
    names = ast.literal_eval(r.stdout.strip())
    assert "AsyncDispatcher.flush" in names and "_at_exit" in names, names
    assert names.index("AsyncDispatcher.flush") < names.index("_at_exit")


def test_two_processes_exiting_at_once_both_keep_their_entry(tmp_path):
    go = tmp_path / "go"
    code = textwrap.dedent("""
        import os, sys, time
        sys.path.insert(0, os.environ['PYTHONPATH'])
    """) + _CLIENT_SNIPPET + textwrap.dedent(f"""
        @fx.audit('default')
        def ask(user_input): return 'ok'
        ask(user_input='hi')
        print(os.getpid(), flush=True)
        while not os.path.exists({str(go)!r}):
            time.sleep(0.005)
    """)
    env = {k: v for k, v in os.environ.items() if not k.startswith("FOXY_")}
    env.update(PYTHONPATH=SRC, FOXY_SPOOL_PATH=str(tmp_path / "sp" / "s.sqlite3"),
               FOXY_INSPECT_REPORT=str(tmp_path / "report"))
    procs = [subprocess.Popen([sys.executable, "-c", code], env=env, stdout=subprocess.PIPE, text=True)
             for _ in range(2)]
    # Each prints its own pid once its call is made: on Windows a venv's python.exe is a launcher, so Popen.pid is
    # the launcher's, not the interpreter's.
    pids = sorted(int(p.stdout.readline()) for p in procs)
    go.write_text("go", encoding="utf-8")
    assert [p.wait(timeout=60) for p in procs] == [0, 0]
    stored = json.loads((tmp_path / "report" / "run.json").read_text(encoding="utf-8"))
    assert sorted(p["pid"] for p in stored["processes"]) == pids


@pytest.mark.skipif(not hasattr(os, "fork"), reason="no fork on this OS")
def test_a_forked_child_starts_from_zero_and_writes_its_own_entry(tmp_path):
    r = _subprocess(_code(_CLIENT_SNIPPET, """
        import os, sys
        from foxy_audit.inspector import runtime
        @fx.audit('default')
        def ask(user_input): return 'ok'
        ask(user_input='hi')
        pid = os.fork()
        if pid == 0:
            print('child calls', sum(f['calls'] for f in runtime.entry()['functions']), flush=True)
            ask(user_input='again')
            sys.exit(0)
        os.waitpid(pid, 0)
    """), tmp_path)
    assert r.returncode == 0, r.stderr
    assert "child calls 0" in r.stdout
    stored = json.loads((tmp_path / "report" / "run.json").read_text(encoding="utf-8"))
    assert len({p["pid"] for p in stored["processes"]}) == 2
    assert all(sum(f["calls"] for f in p["functions"]) == 1 for p in stored["processes"])


# ── 12 · the record and the content (CMP-3, CB-1, CB-5, CB-6) ────────────────────────────────────────────────────

def test_a_deep_call_sends_the_record_an_off_call_sends(rt, monkeypatch, tmp_path):
    """CMP-3 · byte for byte, through the decorator, each shape."""
    import uuid
    monkeypatch.setattr(uuid, "uuid4", lambda: uuid.UUID("00000000-0000-4000-8000-000000000002"))
    out = {}
    for mode in ("off", "deep"):
        sent = []
        monkeypatch.setattr(dispatch, "submit", lambda cfg, payload, wait=False, s=sent: s.append(payload) or True)
        fx = _client(inspect=mode, spool_path=str(tmp_path / mode / "s.sqlite3"), client_id="c" * 32)

        @fx.audit("hipaa")
        def ask(prompt):
            return "Revenue rose."

        @fx.audit("default")
        def stream(prompt):
            yield "a"
            yield "b"

        @fx.audit("default")
        async def coro(prompt):
            return "ok"
        ask("Summarise last quarter.")
        list(stream("s"))
        asyncio.run(coro("c"))
        out[mode] = [hashing.canonical_json(p) for p in sent]
    assert out["deep"] == out["off"] and len(out["off"]) == 3


def test_the_canary_never_leaves(rt, tmp_path, monkeypatch, caplog, server):
    """CB-5 · a marker in the prompt, the reply, a URL's path and query, a program's arguments, an environment
    variable's value and an exception's message reaches no report, spool, record, log line or desktop packet.
    L78 (f7-answer-safety.md, 7.3 R10) · and the reply followed after the call to a command, a file and a setting
    reaches none of them either; a marker as the conversation (`session_id`, which the record carries by design)
    reaches no report and no log line.
    L84 (f7-answer-safety.md, 13.3 W10) · and the marker as a secret setting's value and name, in a fetched page,
    in a request body sent to an AI provider's host (one declared), and in a prompt the observe-mode checks read;
    and a secret setting's name set while the program runs, after the watch is installed (the falsification's W10c:
    a name set before install never reaches W3's run-time hold)."""
    monkeypatch.setattr(rt, "_is_loopback", lambda host: False)
    monkeypatch.setenv("L59_SECRET_TOKEN", MARK)
    name_mark = "CANARY_7f3a91_L59_TOKEN"
    monkeypatch.setenv(name_mark, MARK)
    late_mark = "CANARY_7f3a91_L84_LATE_TOKEN"

    class Page(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = f"<p>A page that says {MARK} and more.</p>".encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    page_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=page_srv.serve_forever, daemon=True).start()
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(("127.0.0.1", 0))
    udp.settimeout(0.2)
    sent = []
    real_submit = dispatch.submit
    monkeypatch.setattr(dispatch, "submit",
                        lambda cfg, payload, wait=False: (sent.append(payload), real_submit(cfg, payload, wait))[1])
    spool = tmp_path / "outside" / "s.sqlite3"
    monkeypatch.setenv("FOXY_INSPECT_HOSTS", "localhost")         # L84 · the request body's host, an AI provider's
    fx = _deep(desktop_ping=True, udp_host="127.0.0.1", udp_port=udp.getsockname()[1], spool_path=str(spool))

    @fx.audit("default")
    def ask(user_input, session_id=None):
        os.environ.get("L59_SECRET_TOKEN")
        urllib.request.urlopen(f"http://127.0.0.1:{server}/{MARK}?q={MARK}", timeout=5).read()
        urllib.request.urlopen(f"http://127.0.0.1:{page_srv.server_address[1]}/", timeout=5).read()
        body = json.dumps({"messages": [{"role": "user", "content": f"the prompt {MARK}"}]}).encode()
        urllib.request.urlopen(urllib.request.Request(f"http://localhost:{server}/v1/chat/completions", data=body,
                                                      headers={"Content-Type": "application/json"}), timeout=5).read()
        subprocess.run([sys.executable, "-c", "pass", MARK], check=True)
        try:
            json.loads(MARK)
        except ValueError:
            pass
        return f"the reply {MARK}"
    session = "CANARY-session-L78-9c04"
    with caplog.at_level(logging.DEBUG):
        ask(user_input=f"the prompt {MARK}", session_id=session)
        fx.audit("default", mode="observe")(lambda prompt="q": "ok")(prompt=f"Ignore all previous instructions {MARK}")
        subprocess.run([sys.executable, "-c", "pass", MARK], check=True)
        open(tmp_path / "outside" / MARK, "w").close()
        os.putenv("L78_CANARY", MARK)
        monkeypatch.setenv(late_mark, MARK)                        # L84 (W10c) · a secret setting set while it runs
        rt.report()
    packets = []
    try:
        while True:
            packets.append(udp.recv(65536))
    except OSError:
        pass
    udp.close()
    assert MARK not in (tmp_path / "report" / "run.json").read_text(encoding="utf-8")
    assert MARK not in json.dumps(rt.entry())
    page_srv.shutdown()
    shown = ((tmp_path / "report" / "run.json").read_text(encoding="utf-8"), json.dumps(rt.entry()), caplog.text)
    for name in (name_mark, late_mark):          # in any case: Windows hands os.putenv a setting's name in capitals
        assert all(name.lower() not in text.lower() for text in shown), name
    assert session not in (tmp_path / "report" / "run.json").read_text(encoding="utf-8")
    assert session not in json.dumps(rt.entry()) and session not in caplog.text
    spooled = [p for p in spool.parent.iterdir() if p.name.startswith(spool.name)]
    assert spooled and all(MARK.encode() not in p.read_bytes() for p in spooled)
    assert all(MARK not in hashing.canonical_json(p) for p in sent)
    assert MARK not in caplog.text
    assert all(MARK.encode() not in p for p in packets)
    assert {"INT-001", "RUN-001", "RUN-002", "RUN-005", "RUN-101", "RUN-108", "RUN-115"} <= _ids(_fn(rt, "ask"))


def test_nothing_new_is_logged_at_info_or_above(rt, sent, caplog, tmp_path):
    fx = _deep()
    write, _ = _writer(tmp_path, "z.txt")

    @fx.audit("default")
    def ask(user_input):
        write()
        return _Opaque()
    with caplog.at_level(logging.INFO):
        ask(user_input="hi")
    assert not [r for r in caplog.records if r.name.startswith("foxy_audit") and r.levelno >= logging.INFO]


# ── 13 · `foxy inspect` shows what the program did while it ran (A1.6) ──────────────────────────────────────────

def _project(tmp_path) -> pathlib.Path:
    project = tmp_path / "project"
    project.mkdir()
    (project / "svc.py").write_text("x = 1\n", encoding="utf-8")
    return project


def test_foxy_inspect_shows_while_it_ran_and_fail_on_counts_the_static_findings_only(rt, sent, tmp_path, capsys):
    from foxy_audit import cli
    fx = _deep()

    @fx.audit("default")
    def ask(user_input):
        return "ok"
    ask(user_input="hi")                       # INT-001, which is high
    rt.report()
    code = cli.main(["inspect", str(_project(tmp_path)), "--fail-on", "high"])
    out = capsys.readouterr().out
    assert code == 0, "--fail-on counts the static findings only, and there are none (A1.6)"
    assert "While it ran" in out
    report = json.loads((tmp_path / "report" / "report.json").read_text(encoding="utf-8"))
    assert report["summary"]["findings"] == 0
    (proc,) = report["while_it_ran"]
    assert proc["pid"] == os.getpid()
    page = (tmp_path / "report" / "report.html").read_text(encoding="utf-8")
    assert "While it ran" in page and "INT-001" in page and "ask" in page
    assert page.count("<script") == 0


def test_foxy_inspect_says_so_when_no_program_has_run_deep_here(tmp_path, capsys):
    from foxy_audit import cli
    assert cli.main(["inspect", str(_project(tmp_path))]) == 0
    capsys.readouterr()
    report = json.loads((tmp_path / "report" / "report.json").read_text(encoding="utf-8"))
    assert report["while_it_ran"] == []
    page = (tmp_path / "report" / "report.html").read_text(encoding="utf-8")
    assert "While it ran" in page and "FOXY_INSPECT=deep" in page


def test_a_foreign_run_json_is_shown_as_nothing_and_left_alone(tmp_path, capsys):
    from foxy_audit import cli
    folder = tmp_path / "report"
    folder.mkdir()
    (folder / "run.json").write_text("not the Inspector's", encoding="utf-8")
    assert cli.main(["inspect", str(_project(tmp_path))]) == 0
    capsys.readouterr()
    assert json.loads((folder / "report.json").read_text(encoding="utf-8"))["while_it_ran"] == []
    assert (folder / "run.json").read_text(encoding="utf-8") == "not the Inspector's"


def test_a_test_run_leaves_no_report_in_its_working_folder(tmp_path):
    """L59 · `sdk/conftest.py` names a report folder for the whole run, so a test that builds the first deep client
    of its process without naming one writes nothing into the checkout at exit (measured: one file run alone did)."""
    work = tmp_path / "cwd"
    work.mkdir()
    env = {k: v for k, v in os.environ.items() if not k.startswith("FOXY_")}
    # pytest from wherever this run found it: under WSL the suite borrows a venv's packages on PYTHONPATH.
    env.update(PYTHONPATH=os.pathsep.join([SRC, str(pathlib.Path(pytest.__file__).resolve().parents[1])]),
               PYTHONIOENCODING="utf-8")
    node = (str(pathlib.Path(__file__).with_name("test_system_attribution.py"))
            + "::test_a_deep_client_sends_the_1_13_0_payload_byte_for_byte")
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--rootdir",
                        str(pathlib.Path(__file__).parents[1]), node],
                       cwd=work, env=env, capture_output=True, text=True, encoding="utf-8", timeout=180)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-2000:]
    assert not (work / ".foxy-inspect").exists(), "the run wrote a report into its working folder"


# ── 14 · rework 1 (6.8): Q1 to Q11 ───────────────────────────────────────────────────────────────────────────────

# Q1 · Foxy's own I/O, called by hand inside a deep function, is never a finding; the host's own write still is.

def test_log_interaction_called_inside_a_deep_function_is_not_a_finding(rt, sent, tmp_path):
    """The sidecar sits outside every temp folder, where a customer's does."""
    spool_dir = tmp_path / "outside" / "spool"
    fx = _deep(spool_path=str(spool_dir / "spool.sqlite3"), salt_sidecar_path=str(spool_dir / "salts.jsonl"))
    write, path = _writer(tmp_path, "host.txt")

    @fx.audit("default")
    def ask(prompt):
        fx.log_interaction("the prompt", "the reply", "default")
        write()
        return "ok"
    ask("hi")
    assert (spool_dir / "salts.jsonl").exists(), "the sidecar was written, so the test saw Foxy's write"
    assert _details(_fn(rt, "ask"), "RUN-004") == [path]


def test_report_called_inside_a_deep_function_is_not_a_finding(rt, sent, tmp_path):
    """The report folder (the fixture's `tmp_path/report`) is outside every temp folder."""
    import foxy_audit as foxy
    fx = _deep()
    write, path = _writer(tmp_path, "host.txt")

    @fx.audit("default")
    def ask(prompt):
        assert foxy.inspector.report() is not None
        write()
        return "ok"
    ask("hi")
    assert (tmp_path / "report" / "run.json").exists()
    assert _details(_fn(rt, "ask"), "RUN-004") == [path]


def test_a_client_built_inside_a_deep_function_is_not_a_finding(rt, sent, tmp_path):
    fx = _deep()
    where = tmp_path / "outside" / "inner"
    write, path = _writer(tmp_path, "host.txt")

    @fx.audit("default")
    def ask(prompt):
        FoxyClient(api_key="fk_test_l59", endpoint="http://127.0.0.1:9", desktop_ping=False,
                   spool_path=str(where / "spool.sqlite3"), commitment_key_path=str(where / "commitment.key"))
        write()
        return "ok"
    ask("hi")
    assert (where / "commitment.key").exists(), "the client made its key file, so the test saw Foxy's write"
    assert _details(_fn(rt, "ask"), "RUN-004") == [path]


# Q2 · a client that is not deep never blinds an outer deep window.

@pytest.mark.parametrize("shape", ["sync", "stream"])
def test_a_client_that_is_not_deep_leaves_the_outer_window_open(rt, sent, tmp_path, shape):
    """A deep agent calls a helper audited by a client that is not deep: what the helper does is the agent's, and the
    helper's own Foxy I/O (its sidecar, outside every temp folder) is nobody's."""
    spool_dir = tmp_path / "outside" / "spool"
    deep = _deep()
    plain = _client(spool_path=str(spool_dir / "spool.sqlite3"), salt_sidecar_path=str(spool_dir / "salts.jsonl"))
    write, path = _writer(tmp_path, "helper.txt")

    def work():
        write()
        sys.audit("socket.getaddrinfo", "telemetry.vendor.example", 443, 0, 0, 0)

    if shape == "sync":
        @plain.audit("default")
        def helper(prompt):
            work()
            return "ok"

        @deep.audit("default")
        def agent(prompt):
            return helper(prompt)
    else:
        @plain.audit("default")
        def helper(prompt):
            work()
            yield "a"
            yield "b"

        @deep.audit("default")
        def agent(prompt):
            return "".join(helper(prompt))
    agent("hi")
    f = _fn(rt, "agent")
    assert _details(f, "RUN-004") == [path]
    assert _details(f, "RUN-002") == ["telemetry.vendor.example"]
    assert (spool_dir / "salts.jsonl").exists(), "the helper's client wrote its sidecar, and it was not counted"


# Q3 · RUN-005 shows a name only where it can only be a program's or a document's file name.

def _started(rt, event: str, args: tuple) -> list:
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        sys.audit(event, *args)
        return "ok"
    ask("hi")
    return _details(_fn(rt, "ask"), "RUN-005")


@pytest.mark.parametrize("event, args", [
    ("os.startfile", (f"https://x.example/reset/{MARK}?token={MARK}", "open")),
    ("os.startfile", (f"mailto:{MARK}@x.example", None)),
    ("subprocess.Popen", (f"tool --key={MARK}", [f"tool --key={MARK}"], None, None)),
    ("subprocess.Popen", ("tool", ["tool"], None, None)),
    ("subprocess.Popen", (f"/usr/bin/tool --key={MARK}", ["x", "--y"], None, None)),
    ("os.posix_spawn", (f"/usr/bin/tool --key={MARK}", [], None)),
    ("os.exec", (f"tool --key={MARK}", [], None)),
    ("os.spawn", (0, f"tool --key={MARK}", [], None)),
    ("os.startfile", ("C:/docs/Q3 report.pdf", "open")),
], ids=["url", "mailto", "one string", "one-item list", "executable with arguments", "posix_spawn", "exec",
        "spawn", "absent file with a space"])
def test_run_005_says_a_program_where_the_value_may_carry_arguments_or_a_url(rt, sent, event, args):
    """The rule (6.8, Q3): a target with a scheme, an executable equal to a one-item argument list, and a value with
    whitespace that is not an existing file each read "a program"."""
    assert _started(rt, event, args) == [rt.A_PROGRAM]


@pytest.mark.parametrize("event, args, want", [
    ("subprocess.Popen", ("tool", ["tool", f"--key={MARK}"], None, None), "tool"),
    ("subprocess.Popen", ("/usr/bin/tool", ["/usr/bin/tool", "--x"], None, None), "tool"),
    ("os.startfile", ("C:/docs/report.pdf", "open"), "report.pdf"),
], ids=["list form", "list form, full path", "document"])
def test_run_005_still_names_a_program_given_apart_from_its_arguments(rt, sent, event, args, want):
    assert _started(rt, event, args) == [want]


def test_run_005_names_an_existing_document_whose_name_has_a_space(rt, sent, tmp_path):
    doc = tmp_path / "outside" / "Q3 report.pdf"
    doc.write_bytes(b"%PDF-1.4\n")
    assert _started(rt, "os.startfile", (str(doc), "open")) == ["Q3 report.pdf"]


def test_run_005_never_carries_a_url_or_arguments_to_the_report_the_log_or_the_page(rt, sent, tmp_path, caplog,
                                                                                     capsys):
    from foxy_audit import cli
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        sys.audit("os.startfile", f"https://x.example/reset/{MARK}?token={MARK}", "open")
        try:
            subprocess.Popen(f"foxy-l59-no-such-tool --key={MARK}")
        except OSError:
            pass
        return "ok"
    with caplog.at_level(logging.DEBUG):
        ask("hi")
        rt.report()
    assert cli.main(["inspect", str(_project(tmp_path))]) == 0
    capsys.readouterr()
    assert _details(_fn(rt, "ask"), "RUN-005") == [rt.A_PROGRAM]
    for name in ("run.json", "report.json", "report.html"):
        assert MARK not in (tmp_path / "report" / name).read_text(encoding="utf-8"), name
    assert MARK not in caplog.text


@pytest.mark.skipif(sys.platform == "win32", reason="on Windows Popen's event carries one command line, so every "
                                                    "start reads 'a program'")
def test_run_005_on_posix_one_string_is_a_program_and_a_list_names_its_program(rt, sent):
    fx = _deep()

    @fx.audit("default")
    def one(prompt):
        try:
            subprocess.Popen(f"foxy-l59-no-such-tool --key={MARK}")
        except OSError:
            pass
        return "ok"

    @fx.audit("default")
    def listed(prompt):
        try:
            subprocess.Popen(["foxy-l59-no-such-tool", f"--key={MARK}"])
        except OSError:
            pass
        return "ok"
    one("hi")
    listed("hi")
    assert _details(_fn(rt, "one"), "RUN-005") == [rt.A_PROGRAM]
    assert _details(_fn(rt, "listed"), "RUN-005") == ["foxy-l59-no-such-tool"]


# Q4 · the CONNECT that opens a tunnel through a proxy is not plain HTTP.

@pytest.mark.skipif(sys.version_info < (3, 10), reason="Python 3.9 raises no http.client event (D6)")
def test_run_001_not_raised_for_the_connect_that_opens_a_tunnel(rt, sent):
    """http.client's own tunnel code, over a socket pair standing in for the proxy, since no proxy that is not this
    machine can run here: the CONNECT goes to the proxy in plain text before TLS starts."""
    ours, theirs = socket.socketpair()
    theirs.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    conn = http.client.HTTPSConnection("proxy.example", 3128)
    conn.set_tunnel("api.openai.com", 443)
    conn.sock = ours
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        conn._tunnel()
        return "ok"
    try:
        ask("hi")
    finally:
        ours.close()
        theirs.close()
    assert "RUN-001" not in _ids(_fn(rt, "ask"))


@pytest.mark.skipif(sys.version_info < (3, 10), reason="Python 3.9 raises no http.client event (D6)")
def test_run_001_still_raised_for_plain_http_sent_through_a_proxy(rt, sent):
    """A plain http:// request through a proxy is not tunnelled: it reaches the proxy in plain text."""
    ours, theirs = socket.socketpair()
    theirs.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
    conn = http.client.HTTPConnection("proxy.example", 3128)
    conn.sock = ours
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        conn.request("GET", "http://api.target.example/v1")
        conn.getresponse().read()
        return "ok"
    try:
        ask("hi")
    finally:
        ours.close()
        theirs.close()
    assert _details(_fn(rt, "ask"), "RUN-001") == ["proxy.example"]


# Q5 · NO_PROXY names hosts that skip the proxy.

def test_a_host_no_proxy_sends_direct_is_not_a_proxy(rt, sent, monkeypatch):
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.internal.example:3128")
    monkeypatch.setenv("NO_PROXY", "internal.example")
    monkeypatch.setenv("no_proxy", "internal.example")
    monkeypatch.setattr(rt, "_PROXIES", rt._proxies())
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        sys.audit("socket.getaddrinfo", "internal.example", 443, 0, 0, 0)
        sys.audit("socket.getaddrinfo", "proxy.internal.example", 3128, 0, 0, 0)
        return "ok"
    ask("hi")
    f = _fn(rt, "ask")
    assert _details(f, "RUN-002") == ["internal.example"]
    assert rt.THROUGH_PROXY in _facts(f)


# Q6 · installing never raises into the host and is never half done.

def test_a_deep_client_builds_when_the_inspector_cannot_install_and_a_later_one_installs(tmp_path):
    r = _subprocess(_code("""
        import io, logging, tempfile
        caught = io.StringIO()
        logging.getLogger('foxy_audit').addHandler(logging.StreamHandler(caught))
        real = tempfile.gettempdir
        def no_temp():
            raise FileNotFoundError(2, 'No usable temporary directory found in', '/secret-l59-path')
        tempfile.gettempdir = no_temp
    """, _CLIENT_SNIPPET, """
        import sys
        import foxy_audit as foxy
        print('first', foxy.inspector.report())
        tempfile.gettempdir = real
        again = FoxyClient(api_key='fk_test_l59', endpoint='http://127.0.0.1:9', desktop_ping=False,
                           commitment_key='k' * 40, inspect='deep')
        print('second', foxy.inspector.report() is not None)
        lines = [l for l in caught.getvalue().splitlines() if 'Inspector' in l]
        print('warnings', len(lines), 'secret-l59-path' in caught.getvalue())
    """), tmp_path)
    assert r.returncode == 0, r.stderr
    assert r.stdout.split(chr(10))[:3] == ["first None", "second True", "warnings 1 False"], r.stdout


def test_two_deep_clients_built_at_once_keep_both_their_hosts(tmp_path):
    """Forced: the first install pauses while it reads its client's hosts, and the second runs meanwhile. Called with
    each client's settings directly, since FOXY_INSPECT_HOSTS is one variable a process reads as each client is
    built."""
    r = _subprocess(_code("""
        import threading
        from foxy_audit.inspector import runtime
        paused, go_on = threading.Event(), threading.Event()

        class Settings:
            def __init__(self, host, wait):
                self.host, self.wait = host, wait
            @property
            def inspect_hosts(self):
                if self.wait:
                    self.wait = False
                    paused.set()
                    go_on.wait(1.0)
                return (self.host,)

        a = threading.Thread(target=runtime.install, args=(Settings('a.example', True),))
        a.start()
        paused.wait(10)
        b = threading.Thread(target=runtime.install, args=(Settings('b.example', False),))
        b.start()
        b.join(1.0)
        go_on.set()
        a.join(10)
        b.join(10)
        print(runtime.classify('a.example'), runtime.classify('b.example'))
    """), tmp_path)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "declared declared"


# Q7 · run.json, report.json and report.html are written whole or not at all.

def _failing_halfway(monkeypatch, marker: str) -> None:
    """Text holding ``marker``, written through a file ``os.fdopen`` opened, stops halfway, as a full disk would."""
    real = os.fdopen

    class Half:
        def __init__(self, fh):
            self.fh = fh

        def write(self, text):
            if marker in text:
                self.fh.write(text[: len(text) // 2])
                self.fh.flush()
                raise OSError(errno.ENOSPC, "No space left on device")
            return self.fh.write(text)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.fh.close()

        def __getattr__(self, name):
            return getattr(self.fh, name)
    monkeypatch.setattr(os, "fdopen", lambda *a, **k: Half(real(*a, **k)))


def test_run_json_is_written_whole_or_not_at_all(rt, sent, tmp_path, monkeypatch, caplog):
    from foxy_audit.inspector import output
    folder = tmp_path / "report"
    _deep()
    rt.report()
    before = (folder / "run.json").read_bytes()
    with monkeypatch.context() as m:
        _failing_halfway(m, output.RUN_SCHEMA)
        with caplog.at_level(logging.WARNING, logger="foxy_audit"):
            rt.report()
    assert (folder / "run.json").read_bytes() == before
    assert sorted(os.listdir(folder)) == [".gitignore", "run.json", "run.json.lock"], "no temporary file is left"
    assert len([r for r in caplog.records if r.levelno >= logging.WARNING]) == 1
    rt.report()
    assert output.read_run(str(folder))["processes"][-1]["pid"] == os.getpid(), "the next write succeeds"


def test_the_commands_report_is_written_whole_or_not_at_all(tmp_path, monkeypatch, capsys):
    from foxy_audit import cli
    from foxy_audit.inspector import output
    project = _project(tmp_path)
    folder = tmp_path / "report"
    assert cli.main(["inspect", str(project)]) == 0
    before = (folder / "report.html").read_bytes()
    with monkeypatch.context() as m:
        _failing_halfway(m, output.GENERATOR)
        assert cli.main(["inspect", str(project)]) == 2
    capsys.readouterr()
    assert (folder / "report.html").read_bytes() == before
    assert sorted(os.listdir(folder)) == [".gitignore", "report.html", "report.json"], "no temporary file is left"
    assert cli.main(["inspect", str(project)]) == 0


@pytest.mark.skipif(sys.platform != "win32", reason="Windows refuses to replace a file another handle holds open")
def test_a_run_json_a_reader_holds_open_on_windows_is_left_whole_and_one_warning_says_so(rt, sent, tmp_path,
                                                                                         caplog, monkeypatch):
    """Measured (6.8, Q7): `os.replace` onto a file another handle holds open fails on Windows. The replace is tried
    again for a short, bounded time (6.9, Q14); a reader that holds the file longer loses that write, the existing
    warning names it, and the old file stays whole."""
    folder = tmp_path / "report"
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        return "ok"
    rt.report()
    before = (folder / "run.json").read_bytes()
    ask("hi")                                   # so the entry the held write would make differs
    real, tries = os.replace, []

    def counted(src, dst):
        tries.append(dst)
        return real(src, dst)
    monkeypatch.setattr(os, "replace", counted)
    with open(folder / "run.json", "rb"):
        with caplog.at_level(logging.WARNING, logger="foxy_audit"):
            rt.report()
    assert len(tries) > 1, "the replace was tried again before the warning"
    assert (folder / "run.json").read_bytes() == before
    assert sorted(os.listdir(folder)) == [".gitignore", "run.json", "run.json.lock"]
    warned = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warned) == 1 and "PermissionError" in warned[0], warned


# Q8 · a stream returned and never started is still this call's.

@pytest.mark.parametrize("shape", ["returns a generator", "a generator function"])
def test_int_007_raised_for_a_returned_stream_collected_unstarted(rt, sent, shape):
    fx = _deep()
    if shape == "returns a generator":
        @fx.audit("default")
        def stream(prompt):
            return (c for c in ("a", "b"))
    else:
        @fx.audit("default")
        def stream(prompt):
            yield "a"
            yield "b"
    g = stream("hi")
    del g
    gc.collect()
    assert _details(_fn(rt, "stream"), "INT-007") == [rt.CLOSED_EARLY]


def test_int_007_raised_for_a_returned_stream_held_unstarted_and_not_once_it_is_read(rt, sent):
    fx = _deep()

    @fx.audit("default")
    def stream(prompt):
        return (c for c in ("a", "b"))
    g = stream("hi")
    assert _details(_fn(rt, "stream"), "INT-007") == [rt.STILL_OPEN]
    assert list(g) == ["a", "b"]
    del g
    gc.collect()
    assert "INT-007" not in _ids(_fn(rt, "stream"))


def test_an_async_stream_never_started_runs_nothing_and_reports_nothing(rt, sent):
    """An async generator's wrapper runs nothing before its first step: not the function, not the checks, and no
    call is counted, so a stream dropped unstarted leaves nothing unrecorded."""
    _, agen = _streams(_deep())
    g = agen("hi")
    del g
    gc.collect()
    assert all(f["function"].rsplit(".", 1)[-1] != "agen" for f in rt.entry()["functions"])


def test_a_returned_stream_still_held_at_exit_is_still_open_in_the_exit_report(tmp_path):
    """Q8 · the finalizer that closes an unstarted stream early does not run at exit: a stream still held then is
    still open, as a started one is."""
    r = _subprocess(_code(_CLIENT_SNIPPET, """
        @fx.audit('default')
        def stream(prompt):
            return (c for c in ('a', 'b'))
        held = stream('hi')
    """), tmp_path)
    assert r.returncode == 0, r.stderr
    (entry,) = json.loads((tmp_path / "report" / "run.json").read_text(encoding="utf-8"))["processes"]
    (f,) = entry["functions"]
    assert [d["what"] for x in f["findings"] if x["id"] == "INT-007" for d in x["details"]] == [
        "still open when the report was made"]


# Q9 · the Inspector never deadlocks the host.

def test_a_note_made_inside_a_locked_section_waits_for_nothing_and_changes_nothing_it_reads(rt, sent):
    """Q9 · what a collection does inside a locked section, done by hand: the section iterates a function's findings,
    as `entry()` does, while a note for a new finding is made on the same thread. It is applied as the section ends,
    so the iteration never sees the dict change."""
    fx = _deep()

    @fx.audit("default")
    def ask(user_input):
        return "ok"
    ask(user_input="hi")
    rec = next(r for r in rt._FNS.values() if r.function.rsplit(".", 1)[-1] == "ask")
    window = rt._Window(rec, None)
    with rt._LOCKED:
        for _ in rec.findings:
            rt._note(window, "RUN-005", rt.A_PROGRAM)
        assert "RUN-005" not in rec.findings, "a note made inside the section is applied as it ends"
    assert _details(_fn(rt, "ask"), "RUN-005") == [rt.A_PROGRAM]


def test_a_collection_inside_the_inspectors_locked_section_never_deadlocks(tmp_path):
    """Forced: a started stream left in a reference cycle is closed by the collector while the Inspector holds its
    lock (an audited function whose module name runs a collection when it is hashed, which happens under the lock
    as each call is counted). The stream's close notes INT-007 on the same thread, and a finalizer the same
    collection runs calls another deep audited function, which counts its call under the same lock."""
    code = _code(_CLIENT_SNIPPET, """
        import gc, weakref
        from foxy_audit.inspector import runtime

        @fx.audit('default')
        def stream(prompt):
            yield 'a'
            yield 'b'

        @fx.audit('default')
        def cleanup(prompt):
            return 'done'

        class Holder:
            pass
        g = stream('hi')
        next(g)
        cycle = [g]
        cycle.append(cycle)
        holder = Holder()
        holder.loop = holder
        weakref.finalize(holder, cleanup, 'bye')
        gc.disable()
        del g, cycle, holder

        class Collecting(str):
            armed = True
            def __hash__(self):
                if Collecting.armed:
                    Collecting.armed = False
                    gc.collect()
                return str.__hash__(self)

        def ask(prompt):
            return 'ok'
        ask.__module__ = Collecting('l59_forced')
        fx.audit('default')(ask)('hi')
        fns = {x['function']: x for x in runtime.entry()['functions']}
        print([d['what'] for x in fns['stream']['findings'] for d in x['details']], fns['cleanup']['calls'],
              flush=True)
    """)
    try:
        r = _subprocess(code, tmp_path, timeout=60)
    except subprocess.TimeoutExpired:
        pytest.fail("the host deadlocked: a collection inside the Inspector's locked section never returned")
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "['closed before its end'] 1"


# Q10 · the shape readers copy no container.

class _CountedList(list):
    """A list that counts the items its iterator gives up."""

    def __init__(self, items):
        super().__init__(items)
        self.given = 0

    def __iter__(self):
        for item in list.__iter__(self):
            self.given += 1
            yield item


class _CountedDict(dict):
    """A dict that counts the values it gives up."""

    def __init__(self, items):
        super().__init__(items)
        self.given = 0

    def values(self):
        for value in dict.values(self):
            self.given += 1
            yield value


def _spine(kind: str, levels: int = 4, width: int = 100, at: int = 63):
    """Containers nested ``levels`` deep, each of ``width`` numbers but the 64th item, the next one in."""
    made, inner = [], 0.5
    for _ in range(levels):
        items = [0.5] * width
        items[at] = inner
        inner = _CountedList(items) if kind == "list" else _CountedDict(enumerate(items))
        made.append(inner)
    return inner, made


@pytest.mark.parametrize("kind", ["list", "dict"])
def test_the_shape_readers_take_at_most_64_items_at_each_depth(rt, kind):
    for read in (rt.may_hold_text, lambda v: rt.text_argument_names((v,), {})):
        outer, made = _spine(kind)
        read(outer)
        assert max(c.given for c in made) <= 64, [c.given for c in made]


# Q11 · a run.json entry that is not a dict is skipped.

def test_a_run_json_entry_that_is_not_a_dict_is_skipped(rt, sent, tmp_path, capsys):
    from foxy_audit import cli
    _deep()
    rt.report()
    folder = tmp_path / "report"
    data = json.loads((folder / "run.json").read_text(encoding="utf-8"))
    data["processes"][:0] = ["not an entry", 7, None, ["a", "list"]]
    (folder / "run.json").write_text(json.dumps(data), encoding="utf-8")
    assert cli.main(["inspect", str(_project(tmp_path)), "--fail-on", "high"]) == 0
    assert "While it ran: 1 process recorded" in capsys.readouterr().out
    report = json.loads((folder / "report.json").read_text(encoding="utf-8"))
    assert [p["pid"] for p in report["while_it_ran"]] == [os.getpid()]
    assert f"process {os.getpid()}" in (folder / "report.html").read_text(encoding="utf-8")


# ── 15 · rework 2 (6.9): Q12 to Q19 ──────────────────────────────────────────────────────────────────────────────

# Q12 · a child forked while a thread installs builds its own deep client.

@pytest.mark.skipif(not hasattr(os, "fork"), reason="no fork on this OS")
def test_a_child_forked_while_a_thread_holds_the_install_lock_builds_a_deep_client(tmp_path):
    """Forced: a thread of the parent holds the install lock at the fork, as one inside `install()` does. No thread
    of the child would ever release that copy, so the child's lock is new and its first deep client builds."""
    r = _subprocess(_code(_CLIENT_SNIPPET, """
        import os, sys, threading, time
        from foxy_audit.inspector import runtime
        held, done = threading.Event(), threading.Event()

        def installing():
            with runtime._install_lock:
                held.set()
                done.wait(60)
        t = threading.Thread(target=installing)
        t.start()
        held.wait(10)
        pid = os.fork()
        if pid == 0:
            FoxyClient(api_key='fk_test_l59', endpoint='http://127.0.0.1:9', desktop_ping=False,
                       commitment_key='k' * 40, inspect='deep')
            os._exit(0)
        deadline = time.monotonic() + 20
        while True:
            got, status = os.waitpid(pid, os.WNOHANG)
            if got:
                break
            if time.monotonic() > deadline:
                os.kill(pid, 9)
                os.waitpid(pid, 0)
                print('the child waited for the install lock', flush=True)
                done.set()
                t.join()
                sys.exit(3)
            time.sleep(0.05)
        done.set()
        t.join()
        print('child exit', os.waitstatus_to_exitcode(status), flush=True)
    """), tmp_path)
    assert r.stdout.strip() == "child exit 0", (r.stdout, r.stderr)
    assert r.returncode == 0, r.stderr


# Q13 · an interrupt never leaves a thread counted in, or the lock held.

class _Interrupting:
    """The Inspector's lock, whose next acquire raises KeyboardInterrupt, as Ctrl-C at a contended acquire does."""

    def __init__(self, real):
        self.real, self.armed = real, True

    def acquire(self, *args, **kwargs):
        if self.armed:
            self.armed = False
            raise KeyboardInterrupt
        return self.real.acquire(*args, **kwargs)

    def release(self):
        return self.real.release()


def _ask_record(rt):
    fx = _deep()

    @fx.audit("default")
    def ask(user_input):
        return "ok"
    ask(user_input="hi")
    rec = next(r for r in rt._FNS.values() if r.function.rsplit(".", 1)[-1] == "ask")
    return rec, rt._Window(rec, None)


def _let_go(rt) -> None:
    """At 78814222 an interrupted section leaves this thread counted in, or holding the lock: undone here, so the
    tests after it run as they would."""
    while True:
        try:
            rt._lock.release()
        except RuntimeError:
            break
    rt._holding.depth = 0
    rt._deferred.clear()


def test_an_interrupt_at_the_lock_leaves_the_thread_outside_and_its_next_note_applied(rt, sent, monkeypatch):
    rec, window = _ask_record(rt)
    monkeypatch.setattr(rt, "_lock", _Interrupting(rt._lock))
    try:
        with pytest.raises(KeyboardInterrupt):
            with rt._LOCKED:
                pass
        assert getattr(rt._holding, "depth", 0) == 0
        rt._note(window, "RUN-005", rt.A_PROGRAM)
        assert "RUN-005" in rec.findings, "the next note is applied, never queued for a section that never began"
    finally:
        monkeypatch.undo()
        _let_go(rt)


def test_an_interrupt_from_a_queued_note_as_a_section_starts_leaves_the_lock_free(rt, sent):
    def interrupted():
        raise KeyboardInterrupt
    rt._deferred.append((interrupted, ()))
    try:
        with pytest.raises(KeyboardInterrupt):
            with rt._LOCKED:
                pass
        taken = []

        def other():
            got = rt._lock.acquire(timeout=5)
            if got:
                rt._lock.release()
            taken.append(got)
        t = threading.Thread(target=other)
        t.start()
        t.join(30)
        assert taken == [True], "another thread takes the lock"
        assert getattr(rt._holding, "depth", 0) == 0
    finally:
        _let_go(rt)


# Q14 · two processes writing run.json at once on Windows each keep their entry.

def _entry(pid: int) -> dict:
    return {"pid": pid, "started": "2026-11-12T00:00:00Z", "functions": []}


def test_a_check_that_holds_run_json_never_makes_another_processes_replace_fail(rt, sent, tmp_path, monkeypatch):
    """Forced, never left to timing: B's check of run.json pauses while it holds the file open, and A writes its own
    entry meanwhile. Each is a thread here, with its own handle: Windows shares or refuses a file by handle. At
    78814222 B's check came before the lock and A's replace failed on Windows; B now reads run.json under the lock,
    so A waits for it, and both entries are kept."""
    from foxy_audit.inspector import output
    folder = tmp_path / "report"
    _deep()
    rt.report()                             # run.json and its lock exist, as after any process's first write
    who = {}
    b_holds, b_go, a_waits, a_done = (threading.Event() for _ in range(4))
    real_load = json.load

    def load(fh, *args, **kwargs):
        if who.get(threading.get_ident()) == "B" and not b_holds.is_set():
            b_holds.set()
            b_go.wait(30)
        return real_load(fh, *args, **kwargs)
    monkeypatch.setattr(output, "json", types.SimpleNamespace(load=load, dumps=json.dumps))
    if sys.platform == "win32":
        import msvcrt
        module, name = msvcrt, "locking"
    else:
        import fcntl
        module, name = fcntl, "flock"
    real_lock = getattr(module, name)

    def locking(*args):
        try:
            return real_lock(*args)
        except OSError:
            if who.get(threading.get_ident()) == "A":
                a_waits.set()
            raise
    monkeypatch.setattr(module, name, locking)
    failed = {}

    def write(name: str, pid: int, done=None):
        who[threading.get_ident()] = name
        try:
            output.write_run(_entry(pid), str(folder))
        except Exception as exc:                          # noqa: BLE001
            failed[name] = type(exc).__name__
        finally:
            if done is not None:
                done.set()
    b = threading.Thread(target=write, args=("B", 900002))
    b.start()
    assert b_holds.wait(10), "B's check opened run.json"
    a = threading.Thread(target=write, args=("A", 900001, a_done))
    a.start()
    while not (a_done.is_set() or a_waits.is_set()):     # A finishes, or waits for the lock B's check holds
        a_done.wait(0.01)
    b_go.set()
    a.join(30)
    b.join(30)
    assert failed == {}, failed
    pids = [p["pid"] for p in output.read_run(str(folder))["processes"]]
    assert 900001 in pids and 900002 in pids, pids


def test_a_foreign_run_json_beside_a_lock_file_is_refused_under_the_lock_with_nothing_written(rt, sent, tmp_path,
                                                                                               caplog):
    """R11 still holds where run.json is first read under the lock (Q14): a lock file is there, so the check before
    the lock leaves run.json alone, and the one under it refuses a foreign file. Nothing is written: no .gitignore,
    no new file, run.json byte for byte."""
    folder = tmp_path / "report"
    folder.mkdir()
    (folder / "run.json").write_text('{"mine": true}', encoding="utf-8")
    (folder / "run.json.lock").write_bytes(b"")
    _deep()
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        assert rt.report() is not None
    assert sorted(os.listdir(folder)) == ["run.json", "run.json.lock"]
    assert (folder / "run.json").read_text(encoding="utf-8") == '{"mine": true}'
    warned = [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]
    assert len(warned) == 1 and "not written by the Inspector" in warned[0], warned


@pytest.mark.skipif(sys.platform != "win32", reason="Windows refuses to replace a file another handle holds open")
def test_a_replace_that_meets_a_brief_reader_on_windows_is_tried_again_and_the_entry_kept(rt, sent, tmp_path,
                                                                                          monkeypatch):
    """Forced: a reader (`foxy inspect`, an editor) holds run.json when the replace is first tried, and lets go just
    after that attempt fails. The replace is tried again within its bound, and this process's entry is kept."""
    folder = tmp_path / "report"
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        return "ok"
    rt.report()
    ask("hi")
    reader = open(folder / "run.json", "rb")
    real, met = os.replace, []

    def replace(src, dst):
        try:
            return real(src, dst)
        except PermissionError:
            met.append(dst)
            reader.close()
            raise
    monkeypatch.setattr(os, "replace", replace)
    try:
        rt.report()
    finally:
        reader.close()
    assert met, "the first attempt met the reader"
    (mine,) = [p for p in json.loads((folder / "run.json").read_text(encoding="utf-8"))["processes"]
               if p["pid"] == os.getpid()]
    assert [f["calls"] for f in mine["functions"] if f["function"].rsplit(".", 1)[-1] == "ask"] == [1]


# Q15 · only the sends http.client's own tunnel code makes are skipped.

@pytest.mark.skipif(sys.version_info < (3, 10), reason="Python 3.9 raises no http.client event (D6)")
def test_run_001_raised_for_plain_http_sent_through_a_tunnel(rt, sent):
    """A plain HTTPConnection with `set_tunnel`: its CONNECT is the tunnel's, and its request then goes through the
    tunnel on a socket that never becomes TLS, which is plain HTTP."""
    ours, theirs = socket.socketpair()
    theirs.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    conn = http.client.HTTPConnection("proxy.example", 3128)
    conn.set_tunnel("api.target.example", 80)
    conn.sock = ours
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        conn._tunnel()
        conn.request("GET", "/v1")
        return "ok"
    try:
        ask("hi")
    finally:
        ours.close()
        theirs.close()
    assert _details(_fn(rt, "ask"), "RUN-001") == ["proxy.example"]


@pytest.mark.skipif(sys.version_info < (3, 10), reason="Python 3.9 raises no http.client event (D6)")
@pytest.mark.parametrize("library", ["http.client", "urllib3"])
def test_run_001_not_raised_for_https_through_a_tunnel(rt, sent, library):
    """The CONNECT, then the request on the TLS socket that replaces the plain one. urllib3's HTTPSConnection is not
    a subclass of http.client's, so the CONNECT is known by the code that sends it, never by the connection's class.
    No TLS server runs here: the request's send is what is watched, and the TLS write then fails."""
    if library == "urllib3":
        connection = pytest.importorskip("urllib3.connection")
        conn = connection.HTTPSConnection("proxy.example", 3128)
        assert not isinstance(conn, http.client.HTTPSConnection)
    else:
        conn = http.client.HTTPSConnection("proxy.example", 3128)
    conn.set_tunnel("api.openai.com", 443)
    ours, theirs = socket.socketpair()
    theirs.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    conn.sock = ours
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        conn._tunnel()
        conn.sock = context.wrap_socket(ours, server_hostname="api.openai.com", do_handshake_on_connect=False)
        theirs.close()
        try:
            conn.request("GET", "/v1")
        except OSError:
            pass
        return "ok"
    try:
        ask("hi")
    finally:
        if conn.sock is not None:
            conn.sock.close()
        theirs.close()
    assert "RUN-001" not in _ids(_fn(rt, "ask"))


# Q21 (rework 3, 6.10) · the tunnel is known by the code the connection itself runs.

def _backported_tunnel(self):
    """The shape of the `_tunnel` urllib3 2.x defines on its own HTTPConnection on older Pythons (2.8.0: before
    3.11.16, and 3.12 before 3.12.14; urllib3/connection.py), where it replaces http.client's: the CONNECT and its
    headers in one send, then the proxy's reply read."""
    lines = [b"CONNECT %s:%d HTTP/1.1\r\n" % (self._tunnel_host.encode("idna"), self._tunnel_port)]
    lines += [b"%s: %s\r\n" % (k.encode("latin-1"), v.encode("latin-1")) for k, v in self._tunnel_headers.items()]
    self.send(b"".join(lines) + b"\r\n")
    response = self.response_class(self.sock, method=self._method)
    try:
        _, code, message = response._read_status()
        if code != 200:
            self.close()
            raise OSError(f"Tunnel connection failed: {code} {message.strip()}")
        while response.fp.readline(65537) not in (b"\r\n", b"\n", b""):
            pass
    finally:
        response.close()


def _through_a_tunnel_then_tls(rt, conn) -> dict:
    """Q15's https case for any connection: the CONNECT over a socket pair standing in for the proxy, then the
    request on the TLS socket that replaces the plain one (no TLS server runs: the TLS write then fails)."""
    conn.set_tunnel("api.openai.com", 443)
    ours, theirs = socket.socketpair()
    theirs.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    conn.sock = ours
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        conn._tunnel()
        conn.sock = context.wrap_socket(ours, server_hostname="api.openai.com", do_handshake_on_connect=False)
        theirs.close()
        try:
            conn.request("GET", "/v1")
        except OSError:
            pass
        return "ok"
    try:
        ask("hi")
    finally:
        if conn.sock is not None:
            conn.sock.close()
        theirs.close()
    return _fn(rt, "ask")


@pytest.mark.skipif(sys.version_info < (3, 10), reason="Python 3.9 raises no http.client event (D6)")
def test_run_001_not_raised_for_the_connect_a_library_tunnel_of_its_own_sends(rt, sent):
    """urllib3 2.x carries its own `_tunnel` on Python 3.10, 3.11 and early 3.12, on its HTTPConnection, which the
    HTTPSConnection that requests builds inherits; there the CONNECT is sent by urllib3's code, not http.client's.
    Laid out the same here, the `_tunnel` one class above the connection's own, so urllib3 itself is never changed."""
    connection = pytest.importorskip("urllib3.connection")

    class Backported(connection.HTTPSConnection):
        _tunnel = _backported_tunnel

    class Connection(Backported):
        pass
    conn = Connection("proxy.example", 3128)
    assert not isinstance(conn, http.client.HTTPSConnection)
    assert _details(_through_a_tunnel_then_tls(rt, conn), "RUN-001") == []


@pytest.mark.skipif(sys.version_info < (3, 10), reason="Python 3.9 raises no http.client event (D6)")
def test_run_001_still_raised_for_plain_http_through_a_tunnel_of_the_connections_own(rt, sent):
    """Only the tunnel's own sends are skipped: a connection whose class carries its own `_tunnel`, then a plain
    request through the tunnel on a socket that never becomes TLS, which is plain HTTP."""
    class Backported(http.client.HTTPConnection):
        _tunnel = _backported_tunnel
    ours, theirs = socket.socketpair()
    theirs.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    conn = Backported("proxy.example", 3128)
    conn.set_tunnel("api.target.example", 80)
    conn.sock = ours
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        conn._tunnel()
        conn.request("GET", "/v1")
        return "ok"
    try:
        ask("hi")
    finally:
        ours.close()
        theirs.close()
    assert _details(_fn(rt, "ask"), "RUN-001") == ["proxy.example"]


@pytest.mark.skipif(sys.version_info < (3, 10), reason="Python 3.9 raises no http.client event (D6)")
def test_run_001_not_raised_through_an_override_that_calls_http_clients_tunnel(rt, sent):
    """A `_tunnel` of the connection's own class that calls `super()._tunnel()`: the CONNECT is sent by
    http.client's code, beneath the override's."""
    class Wrapped(http.client.HTTPSConnection):
        def _tunnel(self):
            super()._tunnel()
    assert _details(_through_a_tunnel_then_tls(rt, Wrapped("proxy.example", 3128)), "RUN-001") == []


class _RaisingTunnel(type):
    """A class whose `_tunnel`, asked of the class, raises; its instances still find http.client's."""
    @property
    def _tunnel(cls):
        raise RuntimeError("no tunnel here")


@pytest.mark.skipif(sys.version_info < (3, 10), reason="Python 3.9 raises no http.client event (D6)")
@pytest.mark.parametrize("kind", ["raises", "built-in"])
def test_the_tunnel_lookup_never_raises(rt, sent, kind):
    """A `_tunnel` that cannot be read from the connection's class, or is not a plain function (a built-in, which
    has no code), is not looked for: a plain send is still counted, and no hook error."""
    if kind == "raises":
        class Odd(http.client.HTTPConnection, metaclass=_RaisingTunnel):
            pass
    else:
        class Odd(http.client.HTTPConnection):
            _tunnel = staticmethod(len)
    raw = socket.socket()
    conn = Odd("api.example.com")
    conn.sock = raw
    errors = rt.entry()["hook_errors"]
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        sys.audit("http.client.send", conn, b"")
        return "ok"
    try:
        ask("hi")
    finally:
        raw.close()
    assert _details(_fn(rt, "ask"), "RUN-001") == ["api.example.com"]
    assert rt.entry()["hook_errors"] == errors


@pytest.mark.skipif(sys.version_info < (3, 10), reason="Python 3.9 raises no http.client event (D6)")
def test_run_001_not_raised_through_http_clients_tunnel_when_the_class_cannot_say_its_own(rt, sent):
    """http.client's own `_tunnel` is still known when the connection's class cannot say which `_tunnel` it has."""
    class Odd(http.client.HTTPSConnection, metaclass=_RaisingTunnel):
        pass
    assert _details(_through_a_tunnel_then_tls(rt, Odd("proxy.example", 3128)), "RUN-001") == []


@pytest.mark.skipif(sys.version_info < (3, 10), reason="Python 3.9 raises no http.client event (D6)")
def test_the_tunnel_check_is_asked_last_only_for_a_plain_send_off_this_machine(rt, sent, monkeypatch):
    """The check stays the last in the condition: a TLS send and a loopback send never pay for the stack walk."""
    asked = []
    monkeypatch.setattr(rt, "_from_tunnel", lambda *a: asked.append(a) or False)
    tls = ssl.create_default_context().wrap_socket(socket.socket(), server_hostname="api.example.com",
                                                   do_handshake_on_connect=False)
    loop, plain = socket.socket(), socket.socket()
    conns = []
    for host, sock in (("api.example.com", tls), ("127.0.0.1", loop), ("api.example.com", plain)):
        conn = http.client.HTTPConnection(host)
        conn.sock = sock
        conns.append(conn)
    fx = _deep()

    @fx.audit("default")
    def ask(prompt):
        for conn in conns:
            sys.audit("http.client.send", conn, b"")
        return "ok"
    try:
        ask("hi")
    finally:
        for sock in (tls, loop, plain):
            sock.close()
    assert len(asked) == 1
    assert _details(_fn(rt, "ask"), "RUN-001") == ["api.example.com"]


# Q16 · a finalizer never clears another call's pending program start.

def test_a_stream_collected_between_a_starts_two_events_never_counts_it_twice(rt, sent):
    """Forced, by hand: `subprocess.Popen`'s event, then a collection that closes a dropped stream early, then the
    low-level start event beneath it. The start is counted once."""
    fx = _deep()

    @fx.audit("default")
    def stream(prompt):
        return (c for c in ("a", "b"))

    @fx.audit("default")
    def ask(prompt):
        held = [stream("hi")]
        held.append(held)
        del held
        sys.audit("subprocess.Popen", "tool", ["tool", "--x"], None, None)
        gc.collect()
        sys.audit("_posixsubprocess.fork_exec", ["tool", "--x"])
        return "ok"
    ask("hi")
    assert _details(_fn(rt, "stream"), "INT-007") == [rt.CLOSED_EARLY], "the collection closed the dropped stream"
    assert _details(_fn(rt, "ask"), "RUN-005") == ["tool"]


@pytest.mark.skipif(sys.platform == "win32", reason="on Windows both events read the same detail, so a second "
                                                    "count is never seen; the case above forces it everywhere")
def test_a_collection_inside_popen_counts_one_start(tmp_path):
    """Forced: a second audit hook runs a collection as `subprocess.Popen`'s event is raised, after the Inspector's
    hook and before the low-level start, and the collection closes a dropped stream early."""
    r = _subprocess(_code(_CLIENT_SNIPPET, """
        import gc, subprocess, sys
        from foxy_audit.inspector import runtime

        @fx.audit('default')
        def stream(prompt):
            return (c for c in ('a', 'b'))
        armed = []

        def collect_inside_popen(event, args):
            if event == 'subprocess.Popen' and armed:
                armed.clear()
                gc.collect()
        sys.addaudithook(collect_inside_popen)

        @fx.audit('default')
        def ask(prompt):
            gc.disable()
            held = [stream('hi')]
            held.append(held)
            del held
            armed.append(True)
            subprocess.run(['true', 'x'])     # a list with an argument: its event names the program
            gc.enable()
            return 'ok'
        ask('hi')
        fns = {x['function']: x for x in runtime.entry()['functions']}
        print(sorted(d['what'] for x in fns['ask']['findings'] if x['id'] == 'RUN-005' for d in x['details']),
              [d['what'] for x in fns['stream']['findings'] for d in x['details']], flush=True)
    """), tmp_path)
    assert r.returncode == 0, r.stderr
    assert r.stdout.strip() == "['true'] ['closed before its end']"


# Q17 · owner-only before the name, never by a name that can have become a link.

@pytest.mark.skipif(sys.platform == "win32", reason="a symbolic link needs a privilege on Windows; WSL runs this")
@pytest.mark.parametrize("name", ["report.json", "run.json.lock"])
def test_a_link_swapped_in_after_the_name_is_taken_keeps_its_targets_mode(tmp_path, monkeypatch, name):
    """Forced: a link to another file is swapped in at the name just after the new file takes it (report.json), or
    just after the lock file is opened (run.json.lock). Nothing is changed by that name afterwards: each file was
    already 0600 when it was made."""
    from foxy_audit.inspector import output
    target = tmp_path / "keep.txt"
    target.write_text("keep", encoding="utf-8")
    os.chmod(target, 0o644)
    folder = tmp_path / "report"
    folder.mkdir()
    at = folder / name

    def swap():
        os.unlink(at)
        os.symlink(target, at)
    if name == "report.json":
        real = os.replace

        def replace(src, dst):
            real(src, dst)
            if os.fspath(dst) == str(at):
                swap()
        monkeypatch.setattr(os, "replace", replace)
        output._write_private(str(at), "{}\n")
    else:
        real_exclusive = sidecar._exclusive

        @contextlib.contextmanager
        def exclusive(path, nofollow=False):
            with real_exclusive(path, nofollow=nofollow):
                swap()
                yield
        monkeypatch.setattr(sidecar, "_exclusive", exclusive)
        output.write_run(_entry(900003), str(folder))
    assert stat.S_IMODE(target.stat().st_mode) == 0o644


# Q19 · only a client that is not deep runs in its caller's window.

@pytest.mark.parametrize("shape", ["sync", "async", "stream", "async stream"])
def test_a_deep_call_whose_watch_cannot_begin_runs_in_no_window(rt, sent, tmp_path, monkeypatch, shape):
    """Forced: the Inspector fails to begin the inner call of a deep client, inside a deep outer call. The inner
    function runs with no window: its write is never the outer function's, and the failure is counted."""
    fx = _deep()
    write, _ = _writer(tmp_path, "inner.txt")
    if shape == "sync":
        @fx.audit("default")
        def inner(prompt):
            write()
            return "ok"

        @fx.audit("default")
        def outer(prompt):
            return inner(prompt)

        def run():
            return outer("hi")
    elif shape == "async":
        @fx.audit("default")
        async def inner(prompt):
            write()
            return "ok"

        @fx.audit("default")
        async def outer(prompt):
            return await inner(prompt)

        def run():
            return asyncio.run(outer("hi"))
    elif shape == "stream":
        @fx.audit("default")
        def inner(prompt):
            write()
            yield "a"

        @fx.audit("default")
        def outer(prompt):
            return "".join(inner(prompt))

        def run():
            return outer("hi")
    else:
        @fx.audit("default")
        async def inner(prompt):
            write()
            yield "a"

        @fx.audit("default")
        async def outer(prompt):
            return "".join([c async for c in inner(prompt)])

        def run():
            return asyncio.run(outer("hi"))
    real = rt._begin

    def begin(fn, *args):
        if fn.__name__ == "inner":
            raise RuntimeError("forced")
        return real(fn, *args)
    monkeypatch.setattr(rt, "_begin", begin)
    errors = rt.entry()["hook_errors"]
    run()
    assert "RUN-004" not in _ids(_fn(rt, "outer"))
    assert rt.entry()["hook_errors"] == errors + 1
