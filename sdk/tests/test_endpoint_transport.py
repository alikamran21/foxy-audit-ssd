"""#413 (IriusRisk IR-3) — the API key does not go out over plain http.

Every request carries ``Authorization: Bearer <api_key>``, and until 1.18.0
nothing looked at the endpoint's scheme: ``FOXY_BACKEND_URL=http://<any host>``
sent the key in cleartext on every upload. The rule now, stated in
``config.py``: ``https://`` anywhere; ``http://`` only to a loopback host
(127.0.0.0/8, ``::1`` and its IPv4-mapped form, or exactly ``localhost``),
judged WITHOUT a DNS lookup; anything else refused at ``FoxyConfig`` build time
unless ``FOXY_ALLOW_INSECURE=1``.

⚠ EVERY DOOR, because a guard on one constructor that another path bypasses is
the shape this repo keeps finding — and TWO ANSWERS, the R3b split: the CODE
door (``FoxyConfig(...)``, ``resolve(endpoint=)``, ``FoxyClient(endpoint=)``,
``foxy doctor --backend``) raises; the ENV door (``FOXY_BACKEND_URL``) must not
stop the host, so it logs once, keeps the events, and every send path refuses
it. Plus the backstop — a row that reached the spool through
``EventSpool.enqueue`` without passing any config — and the two routes to the
wire the configured URL never showed: redirects and proxies.

Run with:  cd sdk && python -m pytest tests/test_endpoint_transport.py -q
"""

from __future__ import annotations

import atexit
import http.server
import json
import logging
import sqlite3
import threading
import time
import uuid

import pytest

import foxy_audit
from foxy_audit import FoxyClient, cli, dispatch
from foxy_audit.config import FoxyConfig, InsecureEndpointError, insecure_endpoint
from foxy_audit.spool import EventSpool

REFUSED = [
    "http://staging.internal:8000",
    "http://10.0.0.5",
    "http://api.example.com/v1/logs/batch",
    "HTTP://api.example.com",
    "  http://api.example.com",           # requests strips it before sending
    "http://0.0.0.0:8000",                # "all interfaces", not loopback
    "http://127.0.0.1.nip.io",            # a NAME that resolves to loopback
    "http://localhost.example.com",
    "http://[::2]:8000",
    "http://",                            # no host at all
    "http://127.1",                       # not a literal ipaddress accepts
]

ALLOWED = [
    "http://127.0.0.1:8000",
    "http://127.5.6.7",
    "http://localhost:8000",
    "http://LOCALHOST",
    "http://[::1]:8000",
    "http://[::ffff:127.0.0.1]:8000",
    "https://api.example.com",
    "https://10.0.0.5:8443",
]


def _fake_key() -> str:
    return f"foxy_sk_TESTONLY{uuid.uuid4().hex}"


@pytest.fixture(autouse=True)
def _no_opt_out(monkeypatch):
    monkeypatch.delenv("FOXY_ALLOW_INSECURE", raising=False)
    monkeypatch.delenv("FOXY_BACKEND_URL", raising=False)
    monkeypatch.delenv("FOXY_API_KEY", raising=False)


@pytest.mark.parametrize("url", REFUSED)
def test_plain_http_off_this_machine_is_refused(url):
    assert insecure_endpoint(url)
    with pytest.raises(InsecureEndpointError, match="FOXY_ALLOW_INSECURE=1"):
        FoxyConfig(endpoint=url)


@pytest.mark.parametrize("url", ALLOWED)
def test_loopback_and_https_still_work(url):
    assert not insecure_endpoint(url)
    assert FoxyConfig(endpoint=url).endpoint == url
    assert FoxyConfig.resolve(endpoint=url).endpoint == url.rstrip("/")


def test_the_default_endpoint_is_accepted():
    assert FoxyConfig().endpoint == "http://127.0.0.1:8000"
    assert FoxyConfig.resolve().endpoint == "http://127.0.0.1:8000"


def test_the_refusal_says_what_to_do_and_prints_no_credential():
    with pytest.raises(InsecureEndpointError) as caught:
        FoxyConfig(endpoint="http://fixture-user:TESTONLY-not-a-password@staging.internal:8000/v1")
    message = str(caught.value)
    assert "https://" in message and "127.0.0.1" in message
    assert "FOXY_ALLOW_INSECURE=1" in message
    assert "staging.internal:8000" in message
    assert "TESTONLY-not-a-password" not in message
    assert "fixture-user" not in message


def test_the_refusal_is_caught_by_its_package_root_name():
    """iris-b1b rework 3 · W4 · the README tells a caller to catch it by this
    name. The import is not the claim; catching the real one is."""
    from foxy_audit import InsecureEndpointError as exported
    with pytest.raises(exported):
        FoxyClient(api_key=_fake_key(), endpoint="http://staging.internal:8000")


# ── every door ──────────────────────────────────────────────────────────────

def test_resolve_kwarg_is_refused():
    with pytest.raises(InsecureEndpointError):
        FoxyConfig.resolve(api_key=_fake_key(), endpoint="http://staging.internal")


def test_foxy_client_kwarg_is_refused():
    with pytest.raises(InsecureEndpointError):
        FoxyClient(api_key=_fake_key(), endpoint="http://staging.internal")


def test_the_cli_refuses_with_the_message_not_a_traceback(monkeypatch, capsys):
    rc = cli.main(["doctor", "--backend", "http://staging.internal:8000",
                   "--api-key", _fake_key()])
    err = capsys.readouterr().err
    assert rc == 2
    assert "FOXY_ALLOW_INSECURE=1" in err and "Traceback" not in err
    monkeypatch.setenv("FOXY_BACKEND_URL", "http://staging.internal:8000")
    assert cli.main(["doctor", "--api-key", _fake_key()]) == 2
    assert "FOXY_BACKEND_URL" in capsys.readouterr().err


# ── item 1 · the ENV door keeps the host running and sends nothing ─────────

def test_the_environment_variable_logs_once_and_does_not_raise(monkeypatch, caplog):
    monkeypatch.setenv("FOXY_BACKEND_URL", "http://env-door-logs.internal:8000")
    with caplog.at_level(logging.ERROR, logger="foxy_audit"):
        cfg = FoxyConfig.resolve(api_key=_fake_key())
        FoxyConfig.resolve(api_key=_fake_key())
    assert cfg.endpoint_refused and not cfg.transport_ok
    errors = [r for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1
    assert "FOXY_BACKEND_URL" in errors[0].getMessage()


def test_the_host_keeps_running_behind_a_refused_environment(monkeypatch, tmp_path):
    """Constructing a client, decorating, and CALLING the decorated function
    all work — the customer's code does not learn about telemetry config."""
    monkeypatch.setenv("FOXY_BACKEND_URL", "http://staging.internal")
    monkeypatch.setattr(foxy_audit, "_default_client", None)
    assert FoxyClient(api_key=_fake_key(), spool_path=str(tmp_path / "a.sqlite3"),
                      desktop_ping=False).cfg.endpoint_refused

    @foxy_audit.audit()
    def answer(prompt):
        return "four"

    assert answer("two plus two?") == "four"


def test_an_event_behind_a_refused_environment_is_kept_and_never_sent(
        monkeypatch, tmp_path, dispatcher):
    monkeypatch.setenv("FOXY_BACKEND_URL", "http://staging.internal:8000")
    path = str(tmp_path / "env-refused.sqlite3")
    cfg = FoxyConfig.resolve(api_key=_fake_key(), spool_path=path)
    sent = []
    d = dispatcher()
    monkeypatch.setattr(d, "_post", lambda endpoint, api_key, body: (
        sent.append(endpoint), _Accepted())[1])
    d.submit(cfg, {"event_id": "evt-env", "client_id": "c-test"})
    d._shutdown = True
    d._thread.join(timeout=10)
    d._flush_spool({path})

    assert sent == []
    conn = sqlite3.connect(path)
    try:
        error, = conn.execute("SELECT last_error FROM spool_events").fetchone()
    finally:
        conn.close()
    assert "InsecureEndpointError" in error


def test_audit_required_turns_it_into_the_error_the_customer_chose(monkeypatch, tmp_path):
    monkeypatch.setenv("FOXY_BACKEND_URL", "http://staging.internal:8000")
    client = FoxyClient(api_key=_fake_key(), spool_path=str(tmp_path / "req.sqlite3"),
                        audit_required=True, timeout=1.0, desktop_ping=False)
    with pytest.raises(foxy_audit.AuditRequiredError):
        client.log_interaction("prompt", "response", policy="default")


def test_the_org_policy_fetch_sends_nothing_to_a_refused_endpoint(monkeypatch):
    from foxy_audit import org_policy
    monkeypatch.setenv("FOXY_BACKEND_URL", "http://staging.internal:8000")
    calls = []
    import requests
    monkeypatch.setattr(requests, "get", lambda *a, **k: calls.append(a))
    org_policy._refresh(FoxyConfig.resolve(api_key=_fake_key()), 0.0)
    assert calls == []


# ── item 8 · a malformed URL is a typed answer, not a traceback ────────────

MALFORMED = ["http://[::1", "http://[::1:8000/v1", "http://host:notaport"]


@pytest.mark.parametrize("url", MALFORMED)
def test_a_malformed_http_url_is_refused_with_the_typed_error(url):
    assert insecure_endpoint(url)                      # and does not raise
    with pytest.raises(InsecureEndpointError):
        FoxyConfig(endpoint=url)


@pytest.mark.parametrize("url", MALFORMED)
def test_a_malformed_url_through_the_cli_is_not_a_traceback(url, capsys):
    assert cli.main(["doctor", "--backend", url, "--api-key", _fake_key()]) == 2
    assert "Traceback" not in capsys.readouterr().err


def test_a_malformed_url_in_the_environment_does_not_raise(monkeypatch):
    monkeypatch.setenv("FOXY_BACKEND_URL", "http://[::1")
    assert FoxyConfig.resolve(api_key=_fake_key()).endpoint_refused


# ── the deliberate opt-out ──────────────────────────────────────────────────

def test_the_opt_out_is_honoured_and_says_so(monkeypatch, caplog):
    monkeypatch.setenv("FOXY_ALLOW_INSECURE", "1")
    monkeypatch.setenv("FOXY_BACKEND_URL", "http://optout-warns.internal:8000")
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        cfg = FoxyConfig.resolve()
    assert cfg.allow_insecure and cfg.endpoint == "http://optout-warns.internal:8000"
    assert any("plain http" in r.getMessage() for r in caplog.records)
    # FoxyClient rebuilds its frozen config; the opt-out must survive that.
    assert FoxyClient().cfg.allow_insecure
    assert FoxyConfig(endpoint="http://staging.internal", allow_insecure=True)


@pytest.mark.parametrize("value", ["", "0", "false", "no", "off", "maybe"])
def test_anything_but_a_yes_is_not_an_opt_out(monkeypatch, value):
    monkeypatch.setenv("FOXY_ALLOW_INSECURE", value)
    with pytest.raises(InsecureEndpointError):
        FoxyConfig.resolve(endpoint="http://staging.internal")


# ── the backstop at the wire ────────────────────────────────────────────────

class _Accepted:
    status_code = 202
    text = ""
    ok = True

    def json(self):
        return {"status": "accepted"}

    def raise_for_status(self):
        return None


@pytest.fixture
def dispatcher():
    made = []

    def build():
        d = dispatch.AsyncDispatcher()
        made.append(d)
        return d

    yield build
    for d in made:
        d._shutdown = True
        d._paths.clear()
        atexit.unregister(d.flush)


def test_a_row_that_bypassed_every_config_is_refused_at_send(tmp_path, dispatcher,
                                                              monkeypatch):
    """``EventSpool.enqueue`` is public and takes any endpoint string. The row
    is KEPT, with the refusal as its ``last_error``; nothing goes on the wire."""
    path = str(tmp_path / "bypass.sqlite3")
    insecure = "http://staging.internal:8000/v1/logs/batch"
    EventSpool(path).enqueue(insecure, _fake_key(),
                             {"event_id": "evt-bypass", "client_id": "c-test"})
    sent = []
    d = dispatcher()
    monkeypatch.setattr(d, "_post", lambda endpoint, api_key, body: (
        sent.append(endpoint), _Accepted())[1])
    d._flush_spool({path})

    assert sent == []
    conn = sqlite3.connect(path)
    try:
        error, = conn.execute("SELECT last_error FROM spool_events").fetchone()
    finally:
        conn.close()
    assert "InsecureEndpointError" in error and "FOXY_ALLOW_INSECURE" in error


def test_the_backstop_lets_a_deliberately_allowed_endpoint_through(
        tmp_path, dispatcher, monkeypatch):
    path = str(tmp_path / "allowed.sqlite3")
    key = _fake_key()
    cfg = FoxyConfig(api_key=key, endpoint="http://lab.internal:8000",
                     spool_path=path, allow_insecure=True)
    sent = []
    d = dispatcher()
    monkeypatch.setattr(d, "_post", lambda endpoint, api_key, body: (
        sent.append((endpoint, api_key)), _Accepted())[1])
    d.submit(cfg, {"event_id": "evt-lab", "client_id": "c-test"})
    d._shutdown = True
    d._thread.join(timeout=10)
    d._flush_spool({path})
    assert sent == [("http://lab.internal:8000/v1/logs/batch", key)]


# ── item 9 · the key does not leave by a redirect or a proxy ────────────────

class _Recorder(http.server.BaseHTTPRequestHandler):
    """Records every request it gets; answers per the server's ``reply``."""

    def _any(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length:
            self.rfile.read(length)
        self.server.seen.append((self.command, self.path,
                                 self.headers.get("Authorization")))
        status, location = self.server.reply
        self.send_response(status)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", "2")
        self.end_headers()
        self.wfile.write(b"{}")

    do_GET = do_POST = _any

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    made = []

    def start(status=202, location=None):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Recorder)
        srv.seen, srv.reply = [], (status, location)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        made.append(srv)
        return srv, f"http://127.0.0.1:{srv.server_address[1]}"

    yield start
    for srv in made:
        srv.shutdown()
        srv.server_close()


def test_a_redirect_does_not_carry_the_key_anywhere(server):
    """``requests`` follows redirects by default; an https endpoint answering
    3xx toward http:// re-sent the bearer header in cleartext. Measured here
    with a loopback 307 toward a second server, which must see nothing."""
    target, target_url = server()
    origin, origin_url = server(status=307, location=target_url + "/v1/logs/batch")
    key = _fake_key()

    resp = dispatch.AsyncDispatcher._post(origin_url + "/v1/logs/batch", key, [])

    assert resp.status_code == 307
    assert [h for _, _, h in origin.seen] == [f"Bearer {key}"]
    assert target.seen == []


# ── gate 3, item 1 · a redirect is a failed delivery: rows kept, no receipt ─

@pytest.mark.parametrize("status", [301, 302, 303, 307, 308])
def test_a_redirect_keeps_the_rows_and_writes_no_receipt(status, server, tmp_path,
                                                         dispatcher):
    """🔴 THE WHOLE FLUSH PATH, against a real server. With redirects off, a 3xx
    walked past ``raise_for_status`` (it raises from 400), its HTML body failed
    ``json()``, the fallback meant for a 202 recorded ``"accepted"``, and
    ``spool.ack`` DELETED the rows and wrote a receipt saying they arrived. A
    test that stops at ``_post`` cannot see that; this one drives
    ``_flush_path`` and then reads the spool."""
    target, target_url = server()
    origin, origin_url = server(status=status, location=target_url + "/v1/logs/batch/")
    key = _fake_key()
    path = str(tmp_path / f"redirect-{status}.sqlite3")
    spool = EventSpool(path)
    for n in range(3):
        spool.enqueue(origin_url + "/v1/logs/batch", key,
                      {"event_id": f"evt-{status}-{n}", "client_id": "c-test"})

    d = dispatcher()
    d._flush_spool({path})

    assert len(origin.seen) == 1 and target.seen == []
    conn = sqlite3.connect(path)
    try:
        rows = conn.execute("SELECT event_id, attempts, last_error FROM spool_events"
                            ).fetchall()
        receipts = conn.execute("SELECT COUNT(*) FROM spool_receipts").fetchone()[0]
    finally:
        conn.close()
    assert sorted(r[0] for r in rows) == [f"evt-{status}-{n}" for n in range(3)]
    assert receipts == 0
    assert all(spool.receipt(f"evt-{status}-{n}") is None for n in range(3))
    assert all(r[1] == 1 for r in rows)
    assert all(f"HTTP {status}" in r[2] and "redirect" in r[2] for r in rows)
    assert all("/v1/logs/batch/" in r[2] for r in rows)


def test_a_redirect_is_not_a_receipt_for_a_waiting_caller(server, tmp_path, dispatcher):
    """``submit(wait=True)`` — the ``audit_required`` path — must not return a
    receipt for a batch the endpoint only redirected."""
    _origin, origin_url = server(status=307, location="/elsewhere")
    cfg = FoxyConfig(api_key=_fake_key(), endpoint=origin_url,
                     spool_path=str(tmp_path / "wait.sqlite3"), timeout=1.0)
    d = dispatcher()
    with pytest.raises(TimeoutError):
        d.submit(cfg, {"event_id": "evt-wait", "client_id": "c-test"}, wait=True)


# ── gate 3, item 2 · doctor reads a redirect as a misconfigured endpoint ───

def test_doctor_does_not_pass_a_redirect(server, capsys, monkeypatch):
    _origin, origin_url = server(status=307, location="/v1/logs/batch/")
    monkeypatch.setattr(cli.udp, "send_ping", lambda *a, **k: True)
    rc = cli.main(["doctor", "--api-key", _fake_key(), "--backend", origin_url])
    out = capsys.readouterr().out
    assert rc == 1
    assert "HTTP 307" in out and "redirect" in out
    assert "test log accepted" not in out and "All set" not in out


# ── #414 · only the backend's own acknowledgement delivers ─────────────────

def _backend_ack(events, status="accepted") -> dict:
    """What the Foxy backend answers (`routers/logs.py`, `ingest_batch`): 202 and one receipt per event."""
    return {"status": "pending", "count": len(events),
            "receipts": [{"event_id": event["event_id"], "status": status} for event in events]}


class _Answers(http.server.BaseHTTPRequestHandler):
    """Answers each POST with ``server.answer(events)``: ``(status, content type, body bytes)``."""

    def do_POST(self):                                   # noqa: N802, http.server's name
        length = int(self.headers.get("Content-Length") or 0)
        events = json.loads(self.rfile.read(length) or b"[]")
        self.server.seen.append([event["event_id"] for event in events])
        status, content_type, raw = self.server.answer(events)
        self.send_response(status)
        if content_type:
            self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        if raw:
            self.wfile.write(raw)

    def log_message(self, *args):
        pass


@pytest.fixture
def answering():
    made = []

    def start(answer):
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Answers)
        srv.seen, srv.answer = [], answer
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        made.append(srv)
        return srv, f"http://127.0.0.1:{srv.server_address[1]}"

    yield start
    for srv in made:
        srv.shutdown()
        srv.server_close()


_JSON = "application/json"

#: Replies a 2xx can carry that are not the backend's acknowledgement of the batch. The first two are the
#: register's own measurements (#414: `200 text/html` and a bodiless `204` each left 0 rows and 3 receipts);
#: the last is a caching proxy replaying an acknowledgement of some earlier batch.
NOT_THE_BACKEND = {
    "a proxy's HTML page": lambda events: (
        200, "text/html; charset=utf-8", b"<html><body>Blocked by your organisation's proxy.</body></html>"),
    "a plain 200": lambda events: (200, "text/plain", b"OK"),
    "an empty 204": lambda events: (204, None, b""),
    "a JSON string": lambda events: (200, _JSON, b'"accepted"'),
    "a JSON list": lambda events: (202, _JSON, b"[]"),
    "an object with no receipts": lambda events: (202, _JSON, b'{"status": "accepted"}'),
    "receipts naming nothing": lambda events: (202, _JSON, b'{"status": "pending", "count": 0, "receipts": []}'),
    "receipts naming other events": lambda events: (
        202, _JSON, json.dumps(_backend_ack([{"event_id": "evt-an-earlier-batch"}])).encode("utf-8")),
}


def _three_rows(tmp_path, url, key, name="ack.sqlite3") -> tuple[str, EventSpool]:
    path = str(tmp_path / name)
    spool = EventSpool(path)
    for n in range(3):
        spool.enqueue(url + "/v1/logs/batch", key, {"event_id": f"evt-{n}", "client_id": "c-test"})
    return path, spool


def _rows_and_receipts(path) -> tuple[list, int]:
    conn = sqlite3.connect(path)
    try:
        rows = conn.execute("SELECT event_id, attempts, last_error FROM spool_events ORDER BY event_id"
                            ).fetchall()
        receipts = conn.execute("SELECT COUNT(*) FROM spool_receipts").fetchone()[0]
    finally:
        conn.close()
    return rows, receipts


@pytest.mark.parametrize("name", sorted(NOT_THE_BACKEND))
def test_a_2xx_that_is_not_the_backends_keeps_every_row_and_writes_no_receipt(name, answering, tmp_path,
                                                                              dispatcher):
    """🟠 #414, THROUGH THE CONSUMER: a real server, the whole flush path, then the spool. Until iris-b13 a 2xx
    whose body was not JSON became ``{"status": "accepted"}``, and so did JSON that was not an object;
    ``spool.ack`` then DELETED the rows and wrote a receipt saying they had arrived. Each of these replies must
    now leave every row spooled, with its reason, and write no receipt."""
    srv, url = answering(NOT_THE_BACKEND[name])
    path, spool = _three_rows(tmp_path, url, _fake_key())

    d = dispatcher()
    d._flush_spool({path})

    rows, receipts = _rows_and_receipts(path)
    status = NOT_THE_BACKEND[name]([])[0]
    assert srv.seen == [["evt-0", "evt-1", "evt-2"]]
    assert [r[0] for r in rows] == ["evt-0", "evt-1", "evt-2"], f"{name}: rows were deleted"
    assert receipts == 0 and all(spool.receipt(f"evt-{n}") is None for n in range(3)), name
    assert all(r[1] == 1 for r in rows)
    assert all("NotAcknowledged" in r[2] and f"HTTP {status}" in r[2]
               and "not with the Foxy backend's acknowledgement" in r[2] for r in rows), rows
    assert "not with the Foxy backend's acknowledgement" in d.health({path})["last_error"]


def test_the_backends_acknowledgement_delivers_and_is_the_receipt(answering, tmp_path, dispatcher):
    """The control: the backend's own reply deletes the rows and is what each receipt records."""
    srv, url = answering(lambda events: (202, _JSON, json.dumps(_backend_ack(events)).encode("utf-8")))
    path, spool = _three_rows(tmp_path, url, _fake_key())

    d = dispatcher()
    d._flush_spool({path})

    rows, receipts = _rows_and_receipts(path)
    assert rows == [] and receipts == 3
    assert [r["event_id"] for r in spool.receipt("evt-1")["receipts"]] == ["evt-0", "evt-1", "evt-2"]
    assert d.health({path})["last_error"] is None


def test_a_duplicate_receipt_is_a_delivery(answering, tmp_path, dispatcher):
    """A resend of rows the backend already holds is answered ``"duplicate"``, which is what makes keeping and
    resending a doubtful batch safe. It must count as delivered, or a resend would never end."""
    _srv, url = answering(lambda events: (
        202, _JSON, json.dumps(_backend_ack(events, status="duplicate")).encode("utf-8")))
    path, _spool = _three_rows(tmp_path, url, _fake_key())

    dispatcher()._flush_spool({path})

    assert _rows_and_receipts(path) == ([], 3)


def test_an_acknowledgement_of_part_of_the_batch_delivers_only_that_part(answering, tmp_path, dispatcher):
    """Rows the reply names are delivered; the one it leaves out is kept, retried, and the readout says so."""
    _srv, url = answering(lambda events: (
        202, _JSON, json.dumps(_backend_ack(events[:2])).encode("utf-8")))
    path, spool = _three_rows(tmp_path, url, _fake_key())

    d = dispatcher()
    d._flush_spool({path})

    rows, receipts = _rows_and_receipts(path)
    assert [(r[0], r[1]) for r in rows] == [("evt-2", 1)] and receipts == 2
    assert spool.receipt("evt-2") is None and spool.receipt("evt-0") is not None
    assert rows[0][2].startswith("NotAcknowledged: ") and "named 2 of the 3 event(s)" in rows[0][2]
    assert d.health({path})["last_error"] == rows[0][2]


def test_a_partial_acknowledgement_is_the_paths_current_error(answering, tmp_path, dispatcher):
    """The spool's own readout names the row tried most often, which can be an older failure still backing off.
    The in-process error keeps ``last_error`` current: after a partial acknowledgement it is that, not the stale
    one, though the pass acked rows."""
    _srv, url = answering(lambda events: (
        202, _JSON, json.dumps(_backend_ack(events[:2])).encode("utf-8")))
    key = _fake_key()
    path, spool = _three_rows(tmp_path, url, key)
    spool.enqueue(url + "/v1/logs/batch", key, {"event_id": "evt-old", "client_id": "c-test"})
    conn = sqlite3.connect(path)
    try:
        with conn:
            conn.execute("UPDATE spool_events SET attempts = 5, next_attempt_at = ?, last_error = ? "
                         "WHERE event_id = 'evt-old'", (time.time() + 3600, "ConnectionError: an earlier outage"))
    finally:
        conn.close()

    d = dispatcher()
    d._flush_spool({path})

    shown = d.health({path})["last_error"]
    assert shown.startswith("NotAcknowledged: ") and "named 2 of the 3 event(s)" in shown, shown


@pytest.mark.parametrize("name", sorted(NOT_THE_BACKEND))
def test_doctor_does_not_pass_a_2xx_that_is_not_the_backends(name, answering, capsys, monkeypatch, tmp_path):
    """#478 · doctor's test record is held to the rule delivery follows (#414): a real server answering each of
    these, and doctor neither says the record was accepted nor exits 0. It says what came back instead."""
    _srv, url = answering(NOT_THE_BACKEND[name])
    monkeypatch.setattr(cli.udp, "send_ping", lambda *a, **k: True)
    monkeypatch.setenv("FOXY_SPOOL_PATH", str(tmp_path / "doctor-414.sqlite3"))
    rc = cli.main(["doctor", "--api-key", _fake_key(), "--backend", url])
    out = capsys.readouterr().out
    status = NOT_THE_BACKEND[name]([])[0]
    assert rc == 1, out
    assert "test log accepted" not in out and "All set" not in out, out
    assert f"answered HTTP {status}" in out and "not the Foxy backend's acknowledgement" in out, out


def test_doctor_shows_what_came_back_on_one_line_with_nothing_unprintable(answering, capsys, monkeypatch, tmp_path):
    """What answered is not to be trusted with the terminal: its body is one line, cut short, escapes replaced."""
    _srv, url = answering(lambda events: (200, "text/plain", b"line one\n\x1b[31mred\x1b[0m " + b"x" * 400))
    monkeypatch.setattr(cli.udp, "send_ping", lambda *a, **k: True)
    monkeypatch.setenv("FOXY_SPOOL_PATH", str(tmp_path / "doctor-body.sqlite3"))
    assert cli.main(["doctor", "--api-key", _fake_key(), "--backend", url]) == 1
    line = next(ln for ln in capsys.readouterr().out.splitlines() if "answered HTTP 200" in ln)
    assert '"line one ?[31mred?[0m x' in line and "\x1b" not in line and "x" * 161 not in line, line


def test_doctor_passes_the_backends_acknowledgement_of_its_record(answering, capsys, monkeypatch, tmp_path):
    """The control: a reply naming the test record's event_id passes, and that id is a fresh one each run."""
    srv, url = answering(lambda events: (202, _JSON, json.dumps(_backend_ack(events)).encode("utf-8")))
    monkeypatch.setattr(cli.udp, "send_ping", lambda *a, **k: True)
    monkeypatch.setenv("FOXY_SPOOL_PATH", str(tmp_path / "doctor-ack.sqlite3"))
    for _ in range(2):
        assert cli.main(["doctor", "--api-key", _fake_key(), "--backend", url]) == 0
        assert "test log accepted (HTTP 202)" in capsys.readouterr().out
    (first,), (second,) = srv.seen
    assert first != second and all(str(uuid.UUID(e)) == e for e in (first, second)), srv.seen


def test_a_2xx_that_is_not_the_backends_is_not_a_receipt_for_a_waiting_caller(answering, tmp_path, dispatcher):
    """``submit(wait=True)`` (the ``audit_required`` path) must not return a receipt the backend never wrote."""
    _srv, url = answering(NOT_THE_BACKEND["a proxy's HTML page"])
    cfg = FoxyConfig(api_key=_fake_key(), endpoint=url,
                     spool_path=str(tmp_path / "wait-414.sqlite3"), timeout=1.0)
    d = dispatcher()
    with pytest.raises(TimeoutError):
        d.submit(cfg, {"event_id": "evt-wait-414", "client_id": "c-test"}, wait=True)


def test_a_proxy_never_sees_a_loopback_request(server, monkeypatch):
    """The loopback carve-out is the one plain-http case allowed without an
    opt-out; ``HTTP_PROXY`` would hand that request, key and all, to another
    machine. The proxy here is a loopback recorder standing in for one."""
    proxy, proxy_url = server()
    backend, backend_url = server()
    for name in ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy"):
        monkeypatch.setenv(name, proxy_url)
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    key = _fake_key()

    dispatch.AsyncDispatcher._post(backend_url + "/v1/logs/batch", key, [])

    assert proxy.seen == []
    assert [h for _, _, h in backend.seen] == [f"Bearer {key}"]


# ── iris-b1b B1 · ALL_PROXY is a proxy too ─────────────────────────────────

_PROXY_VARIABLES = ("HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy",
                    "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy")


@pytest.mark.parametrize("variable", ["ALL_PROXY", "all_proxy"])
def test_all_proxy_never_sees_a_loopback_request(variable, server, monkeypatch):
    """🔴 ``requests`` reads ``ALL_PROXY`` / ``all_proxy`` as the proxy key
    ``"all"``. The loopback carve-out switched off ``"http"`` and ``"https"``
    only, so ``"all"`` survived the merge, ``select_proxy`` picked it, and the
    loopback request — bearer attached — went to the proxy. Measured at
    ``d094286`` with this very recorder: backend 0 requests, proxy 1.

    Each variable ALONE, so neither can pass on the other's account. (On
    Windows the environment is case-insensitive and the two are one variable;
    on POSIX they are two.)"""
    proxy, proxy_url = server()
    backend, backend_url = server()
    for name in _PROXY_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(variable, proxy_url)
    key = _fake_key()

    dispatch.AsyncDispatcher._post(backend_url + "/v1/logs/batch", key, [])

    assert proxy.seen == []
    assert [h for _, _, h in backend.seen] == [f"Bearer {key}"]


@pytest.mark.parametrize("variable", ["http://127.0.0.1_proxy", "all://127.0.0.1_proxy"])
def test_a_host_scoped_environment_proxy_never_sees_a_loopback_request(
        variable, server, monkeypatch):
    """🔴 iris-b1b rework G6 · no list of keys can be complete. ``urllib``
    turns ANY ``<name>_proxy`` variable into the key ``<name>``, so
    ``http://127.0.0.1_proxy`` becomes ``http://127.0.0.1`` — and
    ``select_proxy`` consults ``scheme://host`` and ``all://host`` BEFORE
    ``http`` and ``all``. Reproduced at ``bd965dd``: Windows accepts the
    variable name, and the proxy received the request, bearer attached. A
    loopback endpoint now tells ``requests`` to skip the environment's
    proxies altogether."""
    proxy, proxy_url = server()
    backend, backend_url = server()
    for name in _PROXY_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv(variable, proxy_url)
    key = _fake_key()

    dispatch.AsyncDispatcher._post(backend_url + "/v1/logs/batch", key, [])

    assert proxy.seen == []
    assert [h for _, _, h in backend.seen] == [f"Bearer {key}"]


def _rooted_at_requests(func) -> bool:
    """Does this callee chain — through attributes, calls and subscripts —
    start at the name ``requests``? ``requests.post``, ``requests.api.post``,
    ``requests.Session().post`` and ``requests.sessions.Session().post`` all do."""
    import ast
    while True:
        if isinstance(func, (ast.Attribute, ast.Subscript)):
            func = func.value
        elif isinstance(func, ast.Call):
            func = func.func
        else:
            return isinstance(func, ast.Name) and func.id == "requests"


def _unsent_requests(source: str, where: str = "<snippet>") -> tuple[list, list, list]:
    """``(calls, bare, hidden)`` for one module's source: every call rooted at
    ``requests``; those without ``**send_options(...)``; and every construct
    that would hide a call from this scan — ``from requests import ...``,
    ``import requests... as ...``, a reference to ``requests.Session``."""
    import ast
    calls, bare, hidden = [], [], []
    for node in ast.walk(ast.parse(source, filename=where)):
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "requests":
            hidden.append(f"{where}:{node.lineno} from {node.module} import ...")
        if isinstance(node, ast.Import):
            hidden.extend(f"{where}:{node.lineno} import {alias.name} as {alias.asname}"
                          for alias in node.names
                          if alias.name.split(".")[0] == "requests" and alias.asname)
        if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                and node.value.id == "requests" and node.attr in {"Session", "session"}):
            hidden.append(f"{where}:{node.lineno} requests.{node.attr}")
        if isinstance(node, ast.Call) and _rooted_at_requests(node.func):
            site = f"{where}:{node.lineno} {ast.unparse(node.func)}"
            calls.append(site)
            if not any(kw.arg is None and isinstance(kw.value, ast.Call)
                       and isinstance(kw.value.func, ast.Name)
                       and kw.value.func.id == "send_options"
                       for kw in node.keywords):
                bare.append(site)
    return calls, bare, hidden


def test_every_requests_call_in_the_sdk_passes_the_send_options():
    """A TREE-SCANNING GUARD, so a sixth request cannot forget what the five
    remember. Parsed with ``ast`` rather than grepped: a comment, a docstring
    or a string that mentions ``send_options`` must not satisfy it. EVERY call
    rooted at ``requests`` must carry ``**send_options(...)`` (rework G7: it
    used to see ``requests.<verb>`` only), and anything that would hide a call
    from this scan — ``from requests import ...``, an aliased import, a
    ``Session`` — is refused outright."""
    import pathlib

    package = pathlib.Path(foxy_audit.__file__).resolve().parent
    calls, bare, hidden = [], [], []
    for path in sorted(package.rglob("*.py")):
        found = _unsent_requests(path.read_text(encoding="utf-8"),
                                 path.relative_to(package).as_posix())
        calls += found[0]
        bare += found[1]
        hidden += found[2]

    assert hidden == [], hidden
    # A floor, so a scanner that stopped finding calls cannot pass vacuously:
    # dispatch._post, org_policy._refresh and cli._doctor's three.
    assert len(calls) >= 5, calls
    assert bare == [], f"requests calls without **send_options(...): {bare}"


@pytest.mark.parametrize("snippet", [
    "import requests\nrequests.api.post(url, headers=h)",
    "import requests\nrequests.sessions.Session().post(url, headers=h)",
    "import requests\nrequests.Session().post(url, headers=h)",
    "import requests\nrequests.request('POST', url, headers=h)",
    "from requests import post\npost(url, headers=h)",
    "from requests.api import post\npost(url, headers=h)",
    "import requests as r\nr.post(url, headers=h)",
    "import requests.api as api\napi.post(url, headers=h)",
])
def test_the_send_options_guard_catches_every_shape_of_request(snippet):
    """🔴 iris-b1b rework G7 · the guard saw ``requests.<verb>(...)`` and
    nothing else: ``requests.api.post(...)`` and
    ``requests.sessions.Session().post(...)`` sent the key past it untouched
    (measured against ``bd965dd``'s rule). Each shape, parsed as a snippet, must
    now be caught — as a bare call or as a construct that hides one."""
    _calls, bare, hidden = _unsent_requests(snippet)
    assert bare or hidden, f"the guard let this through: {snippet!r}"


@pytest.mark.parametrize("snippet", [
    "import requests\nrequests.post(url, **send_options(url))",
    "import requests\nrequests.api.post(url, **send_options(url))",
])
def test_the_send_options_guard_passes_a_request_that_carries_them(snippet):
    calls, bare, hidden = _unsent_requests(snippet)
    assert calls and not bare and not hidden


def test_every_request_that_carries_the_key_uses_the_send_options(monkeypatch):
    """The dispatcher, the org-policy fetch and all three doctor requests."""
    import requests
    from foxy_audit import org_policy
    seen = []

    class _Resp:
        status_code = 202
        ok = True
        text = ""
        headers: dict = {}

        def __init__(self, posted=None):
            self._posted = posted

        def json(self):
            # #478 · a POST is acknowledged as the backend acknowledges it, naming each record, or doctor stops
            # after its test record and never makes the two GETs this counts.
            receipts = [{"event_id": e.get("event_id"), "status": "accepted"} for e in self._posted or ()]
            return {"ok": True, "count": 0, "receipts": receipts}

    def record(*args, **kwargs):
        seen.append(kwargs)
        return _Resp(kwargs.get("json"))

    monkeypatch.setattr(requests, "post", record)
    monkeypatch.setattr(requests, "get", record)
    monkeypatch.setattr(cli.udp, "send_ping", lambda *a, **k: True)
    key = _fake_key()
    dispatch.AsyncDispatcher._post("http://127.0.0.1:1/v1/logs/batch", key, [])
    org_policy._refresh(FoxyConfig(api_key=key), 0.0)
    cli.main(["doctor", "--api-key", key, "--backend", "https://doctor.example"])

    assert len(seen) == 5, seen
    assert all(k.get("allow_redirects") is False for k in seen), seen



# ── iris-b1b rework 3 · W1 · the host judged is the host requests connects to ─

AMBIGUOUS = [
    "http://evil.example\\@127.0.0.1:8000",     # urlsplit: 127.0.0.1 · urllib3: evil.example
    "https://evil.example\\@api.example.com",   # over TLS, but to evil.example, not the host shown
    "http://127.0.0.1\\@evil.example:8000",     # the other way round
]


def _spooled(path) -> list:
    conn = sqlite3.connect(path)
    try:
        return conn.execute("SELECT event_id, last_error FROM spool_events").fetchall()
    finally:
        conn.close()


@pytest.mark.parametrize("url", AMBIGUOUS)
def test_a_url_the_two_parsers_read_differently_is_refused_at_the_code_door(url):
    """🔴 ``urllib.parse`` — which every rule here judged with — and urllib3 —
    which ``requests`` sends with — disagree about a backslash in the
    authority. For ``http://evil.example\\@127.0.0.1:8000`` the SDK judged
    loopback while ``requests`` connected to evil.example. Reproduced at
    ``a610c7a``: ``insecure_endpoint`` False, the config accepted."""
    assert insecure_endpoint(url)
    with pytest.raises(InsecureEndpointError, match="backslash"):
        FoxyConfig(endpoint=url)
    with pytest.raises(InsecureEndpointError, match="backslash"):
        FoxyClient(api_key=_fake_key(), endpoint=url)


@pytest.mark.parametrize("url", AMBIGUOUS)
def test_the_environment_door_holds_it_and_says_why(url, monkeypatch, caplog):
    """R3b: logged once, held, the host keeps running — and the message shows
    nothing of the URL, because which part of it is the host is the question,
    and one reading of it has userinfo."""
    from foxy_audit import config
    monkeypatch.setattr(config, "_warned_insecure", set())
    monkeypatch.setenv("FOXY_BACKEND_URL", url)
    with caplog.at_level(logging.ERROR, logger="foxy_audit"):
        cfg = FoxyConfig.resolve(api_key=_fake_key())
    assert cfg.endpoint_refused and not cfg.transport_ok
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 1, errors
    assert "FOXY_BACKEND_URL" in errors[0] and "backslash" in errors[0]
    assert "evil.example" not in errors[0] and url not in errors[0]


@pytest.mark.parametrize("url", AMBIGUOUS)
def test_a_spooled_row_with_such_an_endpoint_is_kept_not_sent(url, tmp_path, dispatcher,
                                                              monkeypatch):
    """The send-time backstop judged with the same predicate, so it let the row
    through too (reproduced at ``a610c7a``: sent, and deleted as delivered)."""
    path = str(tmp_path / "ambiguous-row.sqlite3")
    EventSpool(path).enqueue(dispatch.ingest_url(url), _fake_key(),
                             {"event_id": "evt-ambiguous", "client_id": "c-test"})
    sent = []
    d = dispatcher()
    monkeypatch.setattr(d, "_post", lambda endpoint, api_key, body: (
        sent.append(endpoint), _Accepted())[1])
    d._flush_spool({path})

    assert sent == []
    (event_id, error), = _spooled(path)
    assert event_id == "evt-ambiguous"
    assert "InsecureEndpointError" in error and "backslash" in error


@pytest.fixture
def remote():
    """A recorder on 127.0.0.2, standing in for another machine: anything that
    arrives here left for a host the SDK never judged."""
    try:
        srv = http.server.ThreadingHTTPServer(("127.0.0.2", 0), _Recorder)
    except OSError as exc:
        pytest.skip(f"this platform cannot bind 127.0.0.2 ({exc}) — macOS configures "
                    f"only 127.0.0.1 on its loopback; Linux and Windows bind all of "
                    f"127.0.0.0/8")
    srv.seen, srv.reply = [], (202, None)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv
    srv.shutdown()
    srv.server_close()


@pytest.mark.parametrize("opt_out", [False, True], ids=["", "FOXY_ALLOW_INSECURE"])
@pytest.mark.parametrize("door", ["code", "environment", "org-policy", "spool-row"])
def test_end_to_end_the_host_behind_a_backslash_receives_nothing(door, opt_out, remote,
                                                                 tmp_path, dispatcher,
                                                                 monkeypatch):
    """🔴 THE ATTACK, END TO END: real ``requests``, a real socket.
    ``http://127.0.0.2:<port>\\@127.0.0.1:<port>`` is loopback to ``urlsplit``
    and 127.0.0.2 — the remote stand-in — to urllib3. At ``a610c7a`` the code
    door, the env door and a spooled row each put a POST on 127.0.0.2 with the
    bearer attached (1 request each). Now nothing arrives, through any door,
    with or without the opt-out — and a refused row is kept, not dropped."""
    from foxy_audit import org_policy
    from foxy_audit import spool as spool_mod
    port = remote.server_address[1]
    crafted = f"http://127.0.0.2:{port}\\@127.0.0.1:{port}"
    key = _fake_key()
    path = str(tmp_path / f"e2e-{door}.sqlite3")
    if opt_out:
        monkeypatch.setenv("FOXY_ALLOW_INSECURE", "1")

    def deliver(cfg=None):
        d = dispatcher()
        if cfg is not None:
            d.submit(cfg, {"event_id": "evt-e2e", "client_id": "c-test"})
            d._shutdown = True
            d._thread.join(timeout=10)
        elif opt_out:
            # A config in this process allowed exactly this endpoint.
            d._insecure_ok.add(spool_mod.normal_endpoint(dispatch.ingest_url(crafted)))
        d._flush_spool({path})
        assert [row[0] for row in _spooled(path)] == ["evt-e2e"], "the refused row was not kept"

    if door == "code":
        with pytest.raises(InsecureEndpointError):
            deliver(FoxyConfig(api_key=key, endpoint=crafted, spool_path=path,
                               allow_insecure=opt_out))
    elif door == "environment":
        monkeypatch.setenv("FOXY_BACKEND_URL", crafted)
        deliver(FoxyConfig.resolve(api_key=key, spool_path=path))
    elif door == "org-policy":
        monkeypatch.setenv("FOXY_BACKEND_URL", crafted)
        org_policy._refresh(FoxyConfig.resolve(api_key=key), 0.0)
    else:
        EventSpool(path).enqueue(dispatch.ingest_url(crafted), key,
                                 {"event_id": "evt-e2e", "client_id": "c-test"})
        deliver()

    assert remote.seen == [], f"127.0.0.2 received {remote.seen}"


@pytest.mark.parametrize("url", [
    "https://b\u00fccher.example/v1",       # IDNA to urllib3, Unicode to urlsplit
    "HTTPS://API.Example.com:443",
    "http://[::1]:8000",
    "http://[fe80::1%25eth0]:8000",         # a zone: %25 to urlsplit, % to urllib3
    "https://user:p%40ss@api.example.com",
    "api.example.com/v1",                   # no scheme: requests refuses it before connecting
])
def test_an_ordinary_url_is_not_called_ambiguous(url):
    """The other half: the two parsers SPELL some hosts differently without
    disagreeing about them, and none of those may be refused as a disagreement."""
    from foxy_audit.config import ambiguous_endpoint
    assert not ambiguous_endpoint(url)


def _url_parser_calls(package) -> tuple:
    """``(found, offending)`` in the package folder ``package``, parsed with
    ``ast``: the URL parser calls inside ``spool._read``, and every other call
    of one, and every import of a URL module outside ``spool`` (L80, M3: a
    function of a folder, so a test can run it over a copy)."""
    import ast

    parsers = {"urlsplit", "urlparse", "urlunsplit", "urlunparse", "urljoin",
               "urldefrag", "parse_url",
               "_SPLIT"}            # L80, M3: spool's urlsplit read past its cache
    found, offending = [], []
    for path in sorted(package.rglob("*.py")):
        where = path.relative_to(package).as_posix()
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=where)
        reader = next((node for node in ast.walk(tree) if where == "spool.py"
                       and isinstance(node, ast.FunctionDef) and node.name == "_read"), None)
        inside = range(reader.lineno, reader.end_lineno + 1) if reader else range(0)
        for node in ast.walk(tree):
            modules = ([node.module or ""] if isinstance(node, ast.ImportFrom) else
                       [alias.name for alias in node.names] if isinstance(node, ast.Import) else [])
            for module in modules:
                if (module == "urllib.parse" or module.split(".")[0] == "urllib3") and where != "spool.py":
                    offending.append(f"{where}:{node.lineno} imports {module}")
            if isinstance(node, ast.Call):
                name = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
                if name in parsers:
                    (found if node.lineno in inside else offending).append(f"{where}:{node.lineno} {name}")
    return found, offending


def test_one_function_in_the_sdk_parses_a_url():
    """🔴 rework 3 · W10 · ``spool.normal_endpoint`` re-implemented
    ``config._split``, so a fix to one would miss the other, and the backstop's
    opt-out list (fingerprinted with one) and the loopback judgement (made with
    the other) could drift apart. A TREE SCAN, parsed with ``ast``: in the whole
    package only ``spool._read`` may call a URL parser, and only ``spool`` may
    import one. The scan is ``_url_parser_calls``, run on the installed
    package."""
    import pathlib

    found, offending = _url_parser_calls(pathlib.Path(foxy_audit.__file__).resolve().parent)
    # parse_url, _SPLIT (3.11 and later) and urlsplit (3.9 and 3.10)
    assert len(found) == 3, f"the scan found no reader to exempt: {found}"
    assert offending == [], offending


def test_m3_the_scan_names_a_call_of_spool_split_outside_the_reader(tmp_path):
    """L80, M3, #782 · ``spool._SPLIT`` is ``urlsplit`` read past its cache
    (``urlsplit.__wrapped__``, from 3.11): a call of it outside ``spool._read``
    is a second URL parser. Run over a copy of the package's Python files with
    ``spool._SPLIT(url)`` called in ``config.py``, the scan names that call.
    At 74887ea9 the copy passed.

    FALSIFIED (L80; foxy-extras evidence/l80/falsify/, the run whose record is
    in test_inspector_follow.py's docstring): M3a, ``_SPLIT`` not among the
    parsers, killed by this test and test_one_function_in_the_sdk_parses_a_url
    (2 failed); M3b, the scan reading the installed package, not the folder it
    is given, killed by this test (1 failed)."""
    import pathlib
    import shutil

    source = pathlib.Path(foxy_audit.__file__).resolve().parent
    package = tmp_path / "foxy_audit"
    for path in source.rglob("*.py"):
        target = package / path.relative_to(source)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, target)
    config = package / "config.py"
    text = config.read_text(encoding="utf-8") + "\n\ndef _zq_l80_second_parser(url):\n    return spool._SPLIT(url)\n"
    config.write_text(text, encoding="utf-8")
    line = text.splitlines().index("    return spool._SPLIT(url)") + 1
    found, offending = _url_parser_calls(package)
    assert offending == [f"config.py:{line} _SPLIT"], offending



# ══ iris-b1c ═══════════════════════════════════════════════════════════════
# #416's follow-ups on this surface. Each test failed at 2f4479e.

# ── item 4 · doctor on a refused environment still shows the held backlog ──

def test_doctor_on_a_refused_environment_still_shows_the_backlog(monkeypatch, tmp_path,
                                                                  capsys):
    """`foxy doctor` exited 2 on the refusal before `_delivery()` ran, so the
    backlog the refusal's own ERROR line promises was never shown. The refusal,
    THEN the delivery section, then exit 2 — and nothing sent."""
    import requests

    monkeypatch.setenv("FOXY_BACKEND_URL", "http://staging.internal:8000")
    path = str(tmp_path / "held.sqlite3")
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    key = _fake_key()
    EventSpool(path).enqueue(dispatch.ingest_url("http://staging.internal:8000"), key,
                             {"event_id": "evt-held", "client_id": "c-test"})
    sent = []
    monkeypatch.setattr(requests, "post", lambda *a, **k: sent.append(a))
    monkeypatch.setattr(requests, "get", lambda *a, **k: sent.append(a))

    rc = cli.main(["doctor", "--api-key", key])
    captured = capsys.readouterr()

    assert rc == 2
    assert "refusing the endpoint" in captured.err, captured.err
    assert "1 event(s) pending" in captured.out, captured.out
    assert sent == [], "doctor sent a request to a refused endpoint"
    assert key not in captured.out + captured.err


# ── item 8 · audit_required answers a refused endpoint at once ─────────────

def test_audit_required_refuses_at_once_rather_than_after_the_timeout(monkeypatch,
                                                                       tmp_path):
    """The refusal is known when the config is built, yet every audited call
    waited out the full `timeout` for a receipt that could never come. The
    error is the one the customer chose — `AuditRequiredError` — only sooner,
    and the event is still spooled, exactly as before."""
    import time

    monkeypatch.setenv("FOXY_BACKEND_URL", "http://staging.internal:8000")
    path = str(tmp_path / "fast.sqlite3")
    client = FoxyClient(api_key=_fake_key(), spool_path=path, audit_required=True,
                        timeout=5.0, desktop_ping=False)
    started = time.monotonic()
    with pytest.raises(foxy_audit.AuditRequiredError):
        client.log_interaction("prompt", "response", policy="default")
    took = time.monotonic() - started
    assert took < 2.0, f"AuditRequiredError after {took:.1f}s against a 5s timeout"
    assert EventSpool(path).stats()["pending"] == 1, "the refused event was not kept"


# ── item 11 · no delivery error or warning echoes an endpoint's userinfo ───

class _Refuses422:
    status_code = 422

    def __init__(self, text):
        self.text = text

    def json(self):
        import json
        return json.loads(self.text)

    def raise_for_status(self):
        raise RuntimeError("422 Unprocessable Entity")


def _userinfo_spool(tmp_path, secret, metadata=None):
    endpoint = f"https://svc:{secret}@gateway.example/v1/logs/batch"
    path = str(tmp_path / f"userinfo-{uuid.uuid4().hex[:8]}.sqlite3")
    event = {"event_id": f"evt-{uuid.uuid4().hex[:8]}", "client_id": "c-test"}
    if metadata:
        event["event_metadata"] = metadata
    EventSpool(path).enqueue(endpoint, _fake_key(), event)
    return path, endpoint


def _last_errors(path):
    conn = sqlite3.connect(path)
    try:
        return [r[0] or "" for r in conn.execute("SELECT last_error FROM spool_events")]
    finally:
        conn.close()


def test_a_delivery_error_never_echoes_the_endpoints_userinfo(tmp_path, dispatcher,
                                                              caplog):
    """`requests`' InvalidURL carries the URL it could not parse, userinfo and
    all, and that text went into the row's `last_error`, the dispatcher's
    delivery error for that path (both printed by `foxy doctor`) and the debug
    log."""
    import requests

    secret = f"TESTONLY-userinfo-{uuid.uuid4().hex}"
    path, endpoint = _userinfo_spool(tmp_path, secret)
    d = dispatcher()

    def post(ep, api_key, body):
        raise requests.exceptions.InvalidURL(f"Failed to parse: {ep}")

    d._post = post
    with caplog.at_level(logging.DEBUG, logger="foxy_audit"):
        d._flush_spool({path})
    errors = _last_errors(path)
    assert errors and all("InvalidURL" in e for e in errors), errors
    assert all(secret not in e for e in errors), errors
    assert secret not in (d._delivery_errors.get(path) or ""), d._delivery_errors
    assert "****@" in (d._delivery_errors.get(path) or ""), d._delivery_errors
    assert secret not in caplog.text


@pytest.mark.parametrize("first, metadata, said", [
    ('{"detail": "sys-retired is retired", "msg": "event_metadata contains unsupported fields"}',
     {"system_id": "sys-retired"}, "refused the attribution"),
    ('{"detail": "event_metadata contains unsupported fields: policy_tag_raw is not a '
     'spelling of policy_tag"}', {"policy_tag_raw": "PHI"}, "refused the value of"),
    ('{"detail": [{"msg": "event_metadata contains unsupported fields"}]}',
     {"system_id": "sys-kept"}, "rejected"),
], ids=["attribution", "value", "capability"])
def test_a_delivery_warning_never_echoes_the_endpoints_userinfo(first, metadata, said,
                                                                tmp_path, dispatcher,
                                                                caplog):
    """The three retry loops warn with the endpoint in the message — the row's
    endpoint as stored, userinfo included."""
    secret = f"TESTONLY-userinfo-{uuid.uuid4().hex}"
    path, _endpoint = _userinfo_spool(tmp_path, secret, metadata)
    answers = [_Refuses422(first), _Accepted()]
    d = dispatcher()
    d._post = lambda ep, api_key, body: answers.pop(0)
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        d._flush_spool({path})
    warned = [r.getMessage() for r in caplog.records if said in r.getMessage()]
    assert warned, f"the {said!r} warning never fired: {caplog.text}"
    assert all(secret not in w and "****@gateway.example" in w for w in warned), warned


def test_a_failing_path_or_pass_never_records_an_endpoints_userinfo(tmp_path, dispatcher):
    """The two OTHER places a delivery error is written — a spool path that
    raises (`_flush_spool`, under that path) and a pass that raises (`_run`, the
    loop's own, #424) — carry the exception's own text, and that can quote a URL
    too."""
    secret = f"TESTONLY-userinfo-{uuid.uuid4().hex}"
    quoted = f"cannot reach https://svc:{secret}@gateway.example/v1/logs/batch"

    d = dispatcher()

    def path_raises(*a, **k):
        raise ValueError(quoted)

    d._flush_path = path_raises
    d._flush_spool({str(tmp_path / "a.sqlite3")})
    error = d._delivery_errors.get(str(tmp_path / "a.sqlite3"))
    assert error and secret not in error and "****@" in error, d._delivery_errors

    d = dispatcher()

    def pass_raises(*a, **k):
        raise ValueError(quoted)

    d._flush_spool = pass_raises
    d._compact = lambda: None
    d._shutdown = True
    d._q.put(None)                         # one iteration of the loop, then it exits
    d._run()
    assert d._loop_error and secret not in d._loop_error and "****@" in d._loop_error, d._loop_error


# ── item 12 · three honest messages for what is not a delivery ─────────────

def test_a_redirect_with_an_unreadable_location_is_not_called_missing():
    from foxy_audit.config import redirect_refusal

    assert "no Location header" in redirect_refusal(302, None)
    for unreadable in ("http://[::1", "http://evil.example\\@127.0.0.1:8000/x"):
        said = redirect_refusal(302, unreadable)
        assert "no Location header" not in said, said
        assert "could not be read" in said, said
        assert "evil.example" not in said and "127.0.0.1" not in said, said


def test_an_interim_response_is_not_called_a_redirect():
    from foxy_audit.config import redirect_refusal

    said = redirect_refusal(101, None)
    assert "not a redirect" in said, said
    assert "a redirect." not in said and "Location" not in said, said
    assert "kept and retried" in said, said


# ── item 17 · every third-party module the SDK imports is declared ────────

def test_every_third_party_module_the_sdk_imports_is_a_declared_dependency():
    """`spool.read_endpoint` imports `urllib3` directly, and `pyproject.toml`
    declared only `requests`. Read out of the source and the manifest, so the
    next direct import is caught the day it lands. Module-level imports only:
    an import inside a function or a `try` is an optional extra (presidio)."""
    import ast
    import importlib.util
    import pathlib
    import re

    sdk = pathlib.Path(__file__).resolve().parents[1]
    manifest = (sdk / "pyproject.toml").read_text(encoding="utf-8")
    listed = re.search(r"^dependencies\s*=\s*\[(.*?)\]", manifest, re.S | re.M).group(1)
    declared = {re.split(r"[<>=!~ ;\[]", dep, maxsplit=1)[0].strip().lower()
                for dep in re.findall(r'"([^"]+)"', listed)}

    def third_party(top):
        spec = importlib.util.find_spec(top)
        origin = (spec.origin or "") if spec else ""
        return "site-packages" in origin or "dist-packages" in origin

    imported = {}
    for path in sorted((sdk / "src" / "foxy_audit").glob("*.py")):
        for node in ast.parse(path.read_text(encoding="utf-8")).body:
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and not node.level and node.module:
                names = [node.module]
            for name in names:
                top = name.split(".")[0]
                if top != "foxy_audit" and third_party(top):
                    imported.setdefault(top.lower(), path.name)
    assert "requests" in imported and "urllib3" in imported, imported   # the scan sees them
    missing = {m: where for m, where in imported.items() if m not in declared}
    assert missing == {}, f"imported but not declared in pyproject.toml: {missing}"
