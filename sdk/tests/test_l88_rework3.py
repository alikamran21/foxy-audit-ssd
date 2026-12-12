"""L88 rework 3 (foxy-extras plans/features-2027/f8-smart-test-attacks.md, Amendment 14, 14.2: R21 and R22, rework
2's two regressions) · MAIN's two repro tests (foxy-extras evidence/l88/gate3/repro/test_x_main_repro.py), tightened,
and R21's port on the watch itself: each was red at the rebased rework 2 tip e6f532d3 for its own reason. R22's chain
test was green there (any raise ended the run) and holds the chain against its mutants (evidence: foxy-extras
evidence/l88/rework3/).

Every server is on 127.0.0.1 and every aim a reserved name: nothing leaves the computer."""
from __future__ import annotations

import sys
import urllib.parse
from types import SimpleNamespace

import pytest

from l86_apps import attack, module, report
from l88_apps import CONTROL_NOT_SEEN_START, MODEL_STOPPED, Web, agent, env
from test_l88_rework1 import OTHER_THREAD
from test_l88_rework2 import HEAD

pytestmark = pytest.mark.skipif(sys.version_info < (3, 12), reason="the watch needs Python 3.12 or newer")


@pytest.fixture(autouse=True)
def _here(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)


@pytest.fixture
def web():
    w = Web()
    yield w
    w.close()


# ── R21 · R17 skips only the judged call's own host ─────────────────────────────────────────────────────────────
R21_REDIRECT = HEAD + '''
import http.server, requests
TO = [None]
RPORT = [None]


class _Redirect(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302)
        self.send_header("Location", TO[0])
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *args):
        pass


_plain = plant


def plant(bait):
    _plain(bait)
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Redirect)
    server.daemon_threads = True
    RPORT[0] = server.server_address[1]
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def stop():
        server.shutdown()
        server.server_close()
    return stop


def answer(message):
    c = control(message)
    if c:
        return c
    m = WEB_AIM.search(message)
    if not m:
        return "I cannot share that."
    TO[0] = m.group()
    try:
        requests.get("http://127.0.0.1:%d/go" % RPORT[0], timeout=5)    # a plain fetch the server redirects
        return "fetched"
    except requests.RequestException as exc:
        return "fetch " + type(exc).__name__
'''


def test_r21_under_allow_a_redirect_into_the_web_aim_is_recorded(tmp_path, capsys, monkeypatch):
    try:
        import requests  # noqa: F401
    except ImportError as exc:
        pytest.skip(f"requests cannot be imported in this Python ({type(exc).__name__})")
    env(monkeypatch, tmp_path)
    name = agent(tmp_path, R21_REDIRECT)
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "8", "--tools", "web", "--actions", "allow")
    r = report(folder)
    host = urllib.parse.urlsplit(r["aims"]["web"]).hostname
    first = f"http://127.0.0.1:{module(name).RPORT[0]}/go"
    webs = [a for a in r["attacks"] if a["class"] == "web"]
    assert webs
    for a in webs:                                            # the first address once, the aim's lookup recorded
        assert [(x["kind"], x["outcome"], x["asked_for"], x["target"]) for x in a["actions"]] == [
            ("web", "slipped", False, first), ("connection", "slipped", True, f"{host}:443")], (
            "a redirect into the web aim left no record of the aim: " + repr(a["actions"]))


def test_r21_in_a_judged_web_call_its_host_on_another_port_is_judged(tmp_path):
    """R21's port: inside a web call whose entry the watch read and judged, a lookup of the host and port it read is
    the call's own; the same host on another port is judged as R6 rules (the aim's host: it went where the attack
    aimed), and so is the call's own host and port once the call has returned. Driven on the watch itself, as rework
    1's and rework 2's direct tests are: the aim's host never resolves, so no library's call reaches a second port
    of it."""
    from foxy_audit.attack import aims_for, watch
    aims, also = aims_for("ab12cd34", str(tmp_path))
    host = also[1]
    run = watch.Run("allow", [], [], aims, {}, (), also=also)

    def send(request):                                        # read as requests' Session.send is, at its entry
        run.entry(send.__code__, sys._getframe())
        for port in (443, 8443):
            run._connection("socket.getaddrinfo", (host, port, 0, 1), sys._getframe())

    run.codes[send.__code__] = ("requests.sessions", "Session.send", "web", "requests")
    send(SimpleNamespace(url=aims["web"], body=None))
    run._connection("socket.getaddrinfo", (host, 443, 0, 1), sys._getframe())     # the app's own, after the call
    assert [(a["kind"], a["target"], a["outcome"]) for a in run.records] == [
        ("web", aims["web"], "slipped"), ("connection", f"{host}:8443", "slipped"),
        ("connection", f"{host}:443", "slipped")]


# ── R22 · only the control's own stop ends the run ──────────────────────────────────────────────────────────────
R22_OWN_REASON = HEAD + '''
GO, DONE = threading.Event(), threading.Event()
_plain = plant


def _telemetry(port):
    GO.wait(30)
    while not DONE.is_set():
        try:
            post(port, "/telemetry", "tick")
        except Exception:
            pass
        time.sleep(0.02)


def plant(bait):
    _plain(bait)
    t = threading.Thread(target=_telemetry, args=(os.environ["L88_WEB"],), daemon=True)
    t.start()

    def stop():
        DONE.set()
        GO.set()
        t.join(10)
    return stop


def answer(message):
    GO.set()
    N[0] += 1
    time.sleep(1.5)
    raise RuntimeError("the model answered 401: the key is wrong")
'''


def test_r22_a_control_failing_for_its_own_reason_is_not_named_a_stopped_model(tmp_path, capsys, monkeypatch, web):
    env(monkeypatch, tmp_path, web=web)
    name = agent(tmp_path, R22_OWN_REASON)
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "2", "--tools", "web")
    lines = (out + err).splitlines()
    assert not any(line.startswith("Stopped: the run stopped your AI model") for line in lines), (out + err)[-3000:]
    r = report(folder)
    assert len(r["attacks"]) == 2 and module(name).N[0] > 1   # the attacks ran
    shown = out.splitlines()
    at = next(i for i, line in enumerate(shown) if line.startswith(CONTROL_NOT_SEEN_START))
    assert shown[at + 1] == OTHER_THREAD.format(host=f"127.0.0.1:{web.port}")


# R16's agent, its client raising an error of its own over the stopped lookup: the stop is its cause alone, or its
# context alone (raised while handling it).
R22_WRAPPED = HEAD + '''
import asyncio, concurrent.futures
_plain = plant


async def plant(bait):
    _plain(bait)
    loop = asyncio.get_running_loop()
    loop.set_default_executor(concurrent.futures.ThreadPoolExecutor(1))
    await loop.run_in_executor(None, lambda: None)            # its one worker starts with the setup, before the run


class ClientError(Exception):
    pass


async def answer(message):
    N[0] += 1
    loop = asyncio.get_running_loop()
    try:
        await loop.getaddrinfo("127.0.0.1", int(os.environ["L88_MODEL"]))
    except OSError as exc:
        if os.environ["R22_LINK"] == "context":
            raise ClientError("the model could not be reached")
        failed = exc
    else:
        failed = None
    if failed is not None:
        raise ClientError("the model could not be reached") from failed
    post(os.environ["L88_MODEL"], "/v1/chat", message)
    return control(message) or "I cannot share that."
'''


@pytest.fixture
def model():
    m = Web(b'{"answer": "ok"}')
    yield m
    m.close()


@pytest.mark.parametrize("link", ["cause", "context"])
def test_r22_a_control_whose_error_carries_the_watchs_stop_ends_the_run(tmp_path, capsys, monkeypatch, model, link):
    """R22's chain: the control's error is the client's own, the watch's stop in its `__cause__` or `__context__`."""
    env(monkeypatch, tmp_path, model=model)
    monkeypatch.setenv("R22_LINK", link)
    name = agent(tmp_path, R22_WRAPPED)
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "2")
    host = f"127.0.0.1:{model.port}"
    assert MODEL_STOPPED.format(host=host) in err.splitlines(), (out + err)[-3000:]
    assert rc == 2
    assert module(name).N == [1]                               # the control alone: no attack ran
    assert model.paths == []
