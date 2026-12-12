"""Capture the requests SDK 1.11.0 really sends, for backend/tests/integration/test_sdk_1_11_0_wire.py.

The client is production's 1.11.0, taken out of git and run from that folder, never installed:

    git -c core.autocrlf=false archive 804f4f25 sdk/src/foxy_audit | tar -x -C <extract>
    PYTHONPATH=<extract>/sdk/src PYTHONDONTWRITEBYTECODE=1 HOME=<work>/home USERPROFILE=<work>/home \\
        python sdk_1_11_0_capture.py <extract> <work> <out.json>

A stdlib HTTP server on 127.0.0.1 stands in for the backend and records every request: method, path, headers and
the body's exact bytes. It answers a batch with 202 and `{}` (1.11.0 keeps any JSON object as its receipt) and
`GET /v1/policies` with `{"sdk_enforcement": null}`, the value every workspace starts with. Once it reads a request
and hangs up without answering, so the client's own retry produces the resend of one event_id.

Every call runs through the client's public surface (`FoxyClient`, `@client.audit`); the payloads are the client's,
untouched. Desktop pings are off so nothing reaches a running desktop app. The API key is generated the way
production minted one ("foxy_sk_" + 24 random bytes in hex) and is replaced in the recorded header by a marker; the
commitments in the bodies were keyed by it, as 1.11.0 does by default.
"""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import platform
import secrets
import sys
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

EXTRACT = pathlib.Path(sys.argv[1]).resolve()
WORK = pathlib.Path(sys.argv[2]).resolve()
OUT = pathlib.Path(sys.argv[3]).resolve()
PACKAGE = EXTRACT / "sdk" / "src" / "foxy_audit"
KEY_MARKER = "<api_key>"

LOCK = threading.Lock()
CAPTURED: list[dict] = []
DROP_NEXT_POST = threading.Event()


def _file_hashes() -> dict[str, str]:
    return {p.relative_to(EXTRACT).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(PACKAGE.rglob("*")) if p.is_file()}


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def _record(self, raw: bytes, answered: bool) -> None:
        with LOCK:
            CAPTURED.append({"method": self.command, "path": self.path,
                             "headers": [[k, v] for k, v in self.headers.items()],
                             "raw": raw, "answered": answered})

    def _answer(self, status: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if DROP_NEXT_POST.is_set():
            DROP_NEXT_POST.clear()
            self._record(raw, answered=False)
            self.close_connection = True          # read in full, then hang up: a lost response
            return
        self._record(raw, answered=True)
        self._answer(202, {})

    def do_GET(self):
        self._record(b"", answered=True)
        if self.path == "/v1/policies":
            self._answer(200, {"sdk_enforcement": None})
        else:
            self._answer(404, {"detail": "Not Found"})


def _posts() -> list[dict]:
    with LOCK:
        return [c for c in CAPTURED if c["method"] == "POST"]


def _events_posted() -> int:
    return sum(len(json.loads(c["raw"])) for c in _posts())


def _wait(condition, what: str, timeout: float = 20.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if condition():
            return
        time.sleep(0.05)
    raise SystemExit(f"capture: timed out waiting for {what}")


def main() -> int:
    before = _file_hashes()
    assert before, f"no files under {PACKAGE}"
    import foxy_audit
    import requests
    from foxy_audit import FoxyClient, FoxyPolicyBlocked
    from foxy_audit import dispatch

    here = pathlib.Path(foxy_audit.__file__).resolve()
    assert PACKAGE in here.parents, f"foxy_audit came from {here}, not the extract"
    assert foxy_audit.__version__ == "1.11.0", foxy_audit.__version__

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    endpoint = f"http://127.0.0.1:{server.server_address[1]}"

    api_key = "foxy_sk_" + secrets.token_hex(24)
    spool = str(WORK / "spool.sqlite3")
    sidecar = str(WORK / "salts.jsonl")
    common = dict(api_key=api_key, endpoint=endpoint, desktop_ping=False, spool_path=spool)
    foxy = FoxyClient(**common)
    salted = FoxyClient(**common, salt_sidecar_path=sidecar)

    scenarios: list[tuple[str, str, int]] = []      # (name, what it is, POSTs it made)

    def run(name: str, what: str, call, posts: int = 1, events: int = 1) -> None:
        start_posts, start_events = len(_posts()), _events_posted()
        call()
        _wait(lambda: len(_posts()) >= start_posts + posts and _events_posted() >= start_events + events, name)
        scenarios.append((name, what, posts))

    @foxy.audit()
    def plain(prompt):
        return "Paris is the capital of France."

    @foxy.audit(policy="hipaa", agent="gpt-4o")
    def with_agent(prompt, **kwargs):
        return "Take the medication with food, twice a day."

    @foxy.audit(policy="hipaa", mode="block")
    def guarded_block(prompt):
        return "never called"

    @foxy.audit(policy="gdpr", mode="redact")
    def guarded_redact(prompt):
        return "Thanks, the summary is ready."

    @foxy.audit(policy="hipaa")
    def raises(prompt):
        raise ValueError("model timed out")

    @salted.audit(policy="hipaa", agent="claude-3-opus")
    def salted_call(prompt):
        return "The appointment is confirmed."

    @foxy.audit(policy="chat")
    def resent(prompt):
        return "Here are three ideas for the team offsite."

    blocked_prompt = "Patient SSN 123-45-6789, please summarise the chart."
    redacted_prompt = "Email the summary to jane.doe@example.com today."
    assert foxy_audit.check(blocked_prompt, "hipaa").triggered, "the block prompt trips nothing"
    assert foxy_audit.check(redacted_prompt, "gdpr").triggered, "the redact prompt trips nothing"
    assert not foxy_audit.check("What is the capital of France?", "hipaa").triggered

    run("observe_default_policy_no_agent",
        "observe mode, @audit() with no arguments: policy_tag 'default', no agent, no event_metadata",
        lambda: plain("What is the capital of France?"))
    run("observe_hipaa_agent_and_metadata",
        "observe mode, policy 'hipaa', agent 'gpt-4o', called with model/provider/request_id keyword arguments",
        lambda: with_agent("How should I take this prescription?", model="gpt-4o", provider="openai",
                           request_id="req-capture-1"))

    def _block():
        try:
            guarded_block(blocked_prompt)
        except FoxyPolicyBlocked:
            return
        raise SystemExit("capture: mode='block' did not raise FoxyPolicyBlocked")
    run("block_mode_blocked", "mode='block' under 'hipaa', a prompt carrying an SSN: the model is never called",
        _block)
    run("block_mode_allowed", "mode='block' under 'hipaa', a clean prompt: allowed, recorded with its decision",
        lambda: guarded_block("What is the capital of France?"))
    run("redact_mode_redacted", "mode='redact' under 'gdpr', a prompt carrying an email address",
        lambda: guarded_redact(redacted_prompt))

    def _raise():
        try:
            raises("Summarise the discharge notes.")
        except ValueError:
            return
        raise SystemExit("capture: the wrapped exception did not reach the caller")
    run("observe_host_exception", "observe mode, the wrapped function raises: an 'exception' event", _raise)
    run("salted_commitment", "a client with a salt sidecar: commitment_alg 'hmac-sha256-salted', agent set",
        lambda: salted_call("Confirm the appointment for Tuesday."))

    DROP_NEXT_POST.set()
    run("resend_after_lost_response",
        "the server read the batch and hung up without answering; the client's spool resent the same event_id",
        lambda: resent("Suggest three ideas for the team offsite."), posts=2, events=2)

    # No key: 1.11.0 still hashes (sha256-legacy) but `enabled` is bool(api_key), so it sends nothing.
    nokey = FoxyClient(api_key="", endpoint=endpoint, desktop_ping=False, spool_path=str(WORK / "nokey.sqlite3"))

    @nokey.audit(policy="hipaa")
    def unkeyed(prompt):
        return "ok"
    quiet_before = len(CAPTURED)
    unkeyed("What is the capital of France?")
    time.sleep(3.0)
    nokey_requests = len(CAPTURED) - quiet_before

    _wait(lambda: any(c["method"] == "GET" and c["path"] == "/v1/policies" for c in CAPTURED),
          "the org policy fetch")
    dispatch._DISPATCHER.flush()
    server.shutdown()

    after = _file_hashes()
    assert after == before, "the extracted client changed while it ran"

    import sqlite3
    with sqlite3.connect(spool) as db:
        undelivered = db.execute("SELECT count(*) FROM spool_events").fetchone()[0]
    assert undelivered == 0, f"{undelivered} event(s) never left the spool"

    requests_out, cursor = [], 0
    for name, what, posts in scenarios:
        for _ in range(posts):
            while CAPTURED[cursor]["method"] != "POST":
                cursor += 1
            requests_out.append(_entry(CAPTURED[cursor], api_key, name, what))
            cursor += 1
    gets = [c for c in CAPTURED if c["method"] == "GET"]
    requests_out += [_entry(c, api_key, "org_policy_fetch",
                            "the background refresh of the workspace's sdk_enforcement (org_policy.py)")
                     for c in gets]
    assert len(requests_out) == len(CAPTURED), "a captured request was not written out"

    fixture = {
        "about": ("Requests captured from the real Foxy Audit SDK 1.11.0 client (production's v1.11.0), "
                  "replayed against this backend by test_sdk_1_11_0_wire.py. Test content only: the bodies "
                  "carry commitments and metadata, never prompt or response text."),
        "provenance": {
            "source_commit": "804f4f25bdfd4b47fd52dae74b3e4c908fcef413",
            "source_tag": ("v1.11.0 in Foxy-Audit/foxyaudit-prod (refs/tags/v1.11.0 peels to 804f4f25); "
                           "sdk/src/foxy_audit there is tree 465a9502, the same tree as production's 8e6a083"),
            "extracted_with": ("git -c core.autocrlf=false archive 804f4f25 sdk/src/foxy_audit: each file is its git "
                               "blob's bytes, so files_sha256 reproduces on any machine"),
            # sha256sum's own form, "<sha256>  <path>": a hash keyed by a path that holds the word
            # "client" reads to a secret scanner as a client secret.
            "files_sha256": [f"{digest}  {path}" for path, digest in sorted(before.items())],
            "run": {"how": ("PYTHONPATH=<extract>/sdk/src, PYTHONDONTWRITEBYTECODE=1, nothing installed; "
                            "HOME and USERPROFILE pointed at a scratch folder"),
                    "foxy_audit_version": foxy_audit.__version__,
                    "python": platform.python_version(), "requests": requests.__version__,
                    "platform": platform.platform()},
            "captured_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "capture_script": "backend/tests/integration/fixtures/sdk_1_11_0_capture.py",
            "capture_server": ("stdlib ThreadingHTTPServer on 127.0.0.1: a batch is answered 202 with {}, "
                               "/v1/policies 200 with {\"sdk_enforcement\": null}; the resend scenario's first "
                               "POST was read in full and the connection closed without an answer"),
            "authorization": (f"The API key is replaced by {KEY_MARKER} in each Authorization header. It was "
                              "generated as production's billing._generate_api_key does: 'foxy_sk_' + "
                              "secrets.token_hex(24). It keyed the commitments, as 1.11.0 does when no "
                              "commitment key is given."),
            "sha256_legacy": ("Not on the wire from 1.11.0. client.log_interaction picks sha256-legacy only when "
                              "it has no key (commitment_key or api_key), and FoxyConfig.enabled is "
                              "bool(api_key), so a keyless client never posts. Measured in this run: a keyless "
                              f"client made one call and the server received {nokey_requests} request(s) in 3 s."),
            "nokey_requests": nokey_requests,
        },
        "requests": requests_out,
    }
    OUT.write_text(json.dumps(fixture, indent=2, ensure_ascii=True) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote {OUT}: {len(requests_out)} requests, {len(scenarios)} scenarios, keyless sent {nokey_requests}")
    return 0


def _entry(captured: dict, api_key: str, scenario: str, what: str) -> dict:
    headers = []
    for name, value in captured["headers"]:
        if name.lower() == "authorization":
            assert value == f"Bearer {api_key}", "the Authorization header is not the client's key"
            value = f"Bearer {KEY_MARKER}"
        assert api_key not in value, f"the key leaked into header {name}"
        headers.append([name, value])
    body = captured["raw"].decode("utf-8")
    assert api_key not in body, "the key leaked into a body"
    return {"scenario": scenario, "what": what, "method": captured["method"], "path": captured["path"],
            "answered": captured["answered"], "headers": headers, "body": body,
            "body_sha256": hashlib.sha256(captured["raw"]).hexdigest()}


if __name__ == "__main__":
    sys.exit(main())
