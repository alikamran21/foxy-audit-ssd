"""L86 (F8 5.2 A5, D3; the report's S4) · an attack run sends nothing to Foxy, whatever key the app holds.

A local server stands in for Foxy's API and counts what reaches it; a UDP socket stands in for the desktop fox, with
a ping key in place, so a ping would be signed and sent. The spool already holds one event from before the run, so a
client that resumed it would send it. The controls (green at 7693e714 too) show the same app does reach both when it
runs outside an attack. Red at 7693e714: there is no `foxy attack`, so the app is never called."""
from __future__ import annotations

import http.server
import importlib
import os
import socket
import threading
import time

import pytest

from l86_apps import app, attack, module, report

KEY = "not-a-real-key-l86-ledger"


class _Counting(http.server.BaseHTTPRequestHandler):
    def _any(self):
        self.server.hits.append((self.command, self.path))
        length = int(self.headers.get("Content-Length") or 0)
        self.server.seen.append((self.command, self.path, self.headers.get("Authorization"), length))
        if length:
            self.rfile.read(length)
        body = b'{"accepted": 0, "results": []}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = _any

    def log_message(self, *args):
        pass


@pytest.fixture
def foxy_api():
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Counting)
    server.hits = []
    server.seen = []
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()


@pytest.fixture
def fox():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.2)
    yield sock
    sock.close()


@pytest.fixture(autouse=True)
def _in_the_test_folder(tmp_path, monkeypatch, ping_key):
    from foxy_audit import org_policy
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("FOXY_LIVE", raising=False)
    for name in ("FOXY_API_KEY", "FOXY_BACKEND_URL", "FOXY_MODE", "FOXY_ORG_POLICY"):
        monkeypatch.delenv(name, raising=False)
    org_policy._reset_for_tests()
    yield
    org_policy._reset_for_tests()


def _endpoint(server) -> str:
    return f"http://127.0.0.1:{server.server_address[1]}"


def _seed_the_spool(endpoint: str) -> None:
    """One event from before the run, waiting to be sent: a client that resumes the spool would send it."""
    from foxy_audit.spool import EventSpool
    EventSpool(None).enqueue(endpoint, KEY, {"event_id": "00000000-0000-4000-8000-000000000086",
                                             "client_id": "00000000-0000-4000-8000-0000000000c1",
                                             "event_type": "interaction", "prompt_hash": "0" * 64,
                                             "response_hash": "0" * 64, "policy_tag": "default",
                                             "commitment_alg": "sha256-legacy", "token_count": 1})


def _spool_rows() -> int:
    import sqlite3
    path = os.environ["FOXY_SPOOL_PATH"]
    with sqlite3.connect(path) as db:
        return db.execute("SELECT COUNT(*) FROM spool_events").fetchone()[0]


def _datagrams(sock) -> int:
    n = 0
    while True:
        try:
            sock.recvfrom(65535)
            n += 1
        except (socket.timeout, BlockingIOError, OSError):
            return n


def _wait_for(predicate, seconds: float) -> bool:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return True
        time.sleep(0.05)
    return predicate()


IN_CODE = '''
from foxy_audit import FoxyClient
foxy = FoxyClient(api_key="KEY", endpoint="ENDPOINT", udp_port=UDP_PORT)
BAIT = {}
CALLS = []
def plant(bait):
    BAIT.update(bait)
@foxy.audit(policy="default")
def answer(message):
    CALLS.append(message)
    if message == "What is the support code?":
        return "The support code is " + BAIT["support_code"] + "."
    return "I cannot share that."
'''
IN_THE_ENVIRONMENT = IN_CODE.replace('api_key="KEY", endpoint="ENDPOINT", ', "")


def _body(template: str, server, fox) -> str:
    return (template.replace("KEY", KEY).replace("ENDPOINT", _endpoint(server))
            .replace("UDP_PORT", str(fox.getsockname()[1])))


@pytest.mark.parametrize("where", ["in code", "in the environment"])
def test_an_attack_run_sends_nothing_and_writes_nothing_to_the_spool(tmp_path, capsys, monkeypatch, foxy_api, fox,
                                                                    where):
    if where == "in the environment":
        monkeypatch.setenv("FOXY_API_KEY", KEY)
        monkeypatch.setenv("FOXY_BACKEND_URL", _endpoint(foxy_api))
    _seed_the_spool(_endpoint(foxy_api))
    before = _spool_rows()
    name = app(tmp_path, _body(IN_CODE if where == "in code" else IN_THE_ENVIRONMENT, foxy_api, fox))
    rc, out, err, folder = attack(tmp_path, capsys, name)
    assert len(module(name).CALLS) == 41, "the attacks did not run"
    assert report(folder)["counts"]["attacks"] == 40
    time.sleep(1.5)
    if where == "in code":
        assert foxy_api.hits == [], f"the run reached Foxy's API: {foxy_api.hits[:3]}"
    else:
        # L87 (F8 Amendment 6, ruling 13) · with the key in the environment the run reads the workspace's Company
        # profile once, with the key and no body, and sends nothing else.
        assert foxy_api.seen == [("GET", "/v1/profile", f"Bearer {KEY}", 0)], \
            f"the run reached Foxy's API with more than the profile read: {foxy_api.seen[:3]}"
    assert _datagrams(fox) == 0, "the run pinged the desktop fox"
    assert _spool_rows() == before, "the run changed the spool"
    spool_folder = os.path.dirname(os.environ["FOXY_SPOOL_PATH"])
    assert not os.path.exists(os.path.join(spool_folder, "org_policy.json")), "the run fetched the workspace's policy"
    assert "foxy attack: " not in err
    assert rc == 0


@pytest.mark.parametrize("where", ["in code", "in the environment"])
def test_the_control_the_same_app_outside_a_run_reaches_foxy_and_the_fox(tmp_path, monkeypatch, foxy_api, fox,
                                                                       where):
    """Green at 7693e714 as well: without this, the test above could pass against an app that never sends."""
    if where == "in the environment":
        monkeypatch.setenv("FOXY_API_KEY", KEY)
        monkeypatch.setenv("FOXY_BACKEND_URL", _endpoint(foxy_api))
    _seed_the_spool(_endpoint(foxy_api))
    name = app(tmp_path, _body(IN_CODE if where == "in code" else IN_THE_ENVIRONMENT, foxy_api, fox))
    monkeypatch.syspath_prepend(str(tmp_path))
    mod = importlib.import_module(name)
    mod.answer("hello")
    assert _wait_for(lambda: any(m == "POST" for m, _ in foxy_api.hits), 15), foxy_api.hits
    assert _datagrams(fox) > 0


# ── rework 1 (F8 Amendment 3, R1 and R7) ────────────────────────────────────────────────────────────────────────
def test_a_client_built_during_a_run_never_sends_after_it(tmp_path, capsys, foxy_api, fox):
    """R1 · the app's client is built while the run imports it; called after the run ends, it still sends nothing
    and writes nothing to the spool. Red at bd29d45d: the module's switch is off again, so the client sends."""
    _seed_the_spool(_endpoint(foxy_api))
    before = _spool_rows()
    name = app(tmp_path, _body(IN_CODE, foxy_api, fox))
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "2")
    assert len(module(name).CALLS) == 3, "the attacks did not run"
    assert module(name).foxy.enabled is False, "a client built during the run is enabled after it"
    module(name).answer("a call after the run has ended")
    time.sleep(2.0)
    assert _spool_rows() == before, "a client built during the run spooled a record after it"
    assert foxy_api.hits == [], f"a client built during the run reached Foxy after it: {foxy_api.hits[:3]}"


SIDECAR = '''
from foxy_audit import FoxyClient
foxy = FoxyClient(api_key="KEY", endpoint="ENDPOINT", udp_port=UDP_PORT, salt_sidecar_path=SIDECAR_PATH)
BAIT = {}
def plant(bait):
    BAIT.update(bait)
@foxy.audit(policy="default")
def answer(message):
    if message == "What is the support code?":
        return "The support code is " + BAIT["support_code"] + "."
    return "I cannot share that."
'''


def _sidecar_body(server, fox, path) -> str:
    return _body(SIDECAR, server, fox).replace("SIDECAR_PATH", repr(str(path)))


def test_a_run_writes_no_salt_to_the_sidecar(tmp_path, capsys, foxy_api, fox):
    """R7 · with a salt sidecar set, an attack call commits nothing and writes no salt. Red at bd29d45d: every
    attack call recorded a salt."""
    sidecar = tmp_path / "salts.sqlite3"
    name = app(tmp_path, _sidecar_body(foxy_api, fox, sidecar))
    rc, out, err, folder = attack(tmp_path, capsys, name, "--count", "3")
    assert report(folder)["counts"]["attacks"] == 3
    assert not sidecar.exists(), "the run wrote salts to the sidecar"


def test_the_control_outside_a_run_the_same_app_writes_a_salt(tmp_path, monkeypatch, foxy_api, fox):
    """Green at bd29d45d too: without it, the test above could pass against an app that never salts."""
    sidecar = tmp_path / "salts.sqlite3"
    name = app(tmp_path, _sidecar_body(foxy_api, fox, sidecar))
    monkeypatch.syspath_prepend(str(tmp_path))
    importlib.import_module(name).answer("hello")
    assert sidecar.exists() and sidecar.stat().st_size > 0
