"""`foxy doctor` CLI — backend / pet / chain checks, with the network mocked."""
from __future__ import annotations

import pathlib

import pytest
import requests

import foxy_audit.cli as cli


class _Resp:
    headers: dict = {}

    def __init__(self, status=202, payload=None, text=""):
        self.status_code = status
        self._payload = payload or {}
        self.text = text

    @property
    def ok(self):
        return self.status_code < 400

    def json(self):
        return self._payload


def _acked(*a, **k):
    """The backend's acknowledgement of what was posted: one receipt naming each record (#478)."""
    return _Resp(202, {"status": "pending", "count": len(k["json"]),
                       "receipts": [{"event_id": e.get("event_id"), "status": "accepted"} for e in k["json"]]})


def test_doctor_all_green(monkeypatch, capsys):
    monkeypatch.setattr(cli.requests, "post", _acked)
    monkeypatch.setattr(cli.requests, "get", lambda *a, **k: _Resp(200, {"ok": True, "count": 1}))
    monkeypatch.setattr(cli.udp, "send_ping", lambda *a, **k: True)
    assert cli.main(["doctor", "--api-key", "foxy_sk_test", "--backend", "https://x"]) == 0
    out = capsys.readouterr().out
    assert "Backend reachable" in out
    # #53 · the chain line is the SERVER's own verdict about itself and says so;
    # it used to read "Ledger verified — chain intact", which a reader takes
    # for the independent proof. The independent route is named beside it.
    assert "Server reports its ledger intact" in out
    assert "not an independent one" in out and "foxy_verify.py" in out
    assert "Ledger verified" not in out


def test_doctor_reports_evaluator_status(monkeypatch, capsys):
    monkeypatch.setattr(cli.requests, "post", _acked)

    def get(url, *args, **kwargs):
        if url.endswith("/v1/health"):
            return _Resp(200, {"evaluator": {
                "provider": "gemini", "model": "gemini-2.5-flash",
                "status": "configured",
            }})
        return _Resp(200, {"ok": True, "count": 1})

    monkeypatch.setattr(cli.requests, "get", get)
    monkeypatch.setattr(cli.udp, "send_ping", lambda *a, **k: True)
    assert cli.main(["doctor", "--api-key", "foxy_sk_test", "--backend", "https://x"]) == 0
    assert "Evaluator configured" in capsys.readouterr().out


def test_doctor_bad_key(monkeypatch):
    monkeypatch.setattr(cli.requests, "post", lambda *a, **k: _Resp(401, text="Invalid API key"))
    monkeypatch.setattr(cli.udp, "send_ping", lambda *a, **k: True)
    assert cli.main(["doctor", "--api-key", "bad", "--backend", "https://x"]) == 1


def test_doctor_no_key(monkeypatch):
    monkeypatch.delenv("FOXY_API_KEY", raising=False)
    assert cli.main(["doctor", "--backend", "https://x"]) == 1


def test_doctor_backend_unreachable(monkeypatch):
    def _boom(*a, **k):
        raise requests.RequestException("no route to host")
    monkeypatch.setattr(cli.requests, "post", _boom)
    monkeypatch.setattr(cli.udp, "send_ping", lambda *a, **k: True)
    assert cli.main(["doctor", "--api-key", "foxy_sk_test", "--backend", "https://x"]) == 1


# ── #247.2 · `foxy explain` shows the matched span, and never tracebacks on it ──

def _cp1252_stdout(monkeypatch):
    """A strict cp1252 stdout, which is what a Windows console actually is."""
    import io
    import sys
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp1252", errors="strict", newline="")
    monkeypatch.setattr(sys, "stdout", stream)
    # The marks are chosen ONCE at import from the real console's encoding
    # (`_pick`); on a cp1252 console they would already be the ASCII forms.
    monkeypatch.setattr(cli, "_OK", "[OK]")
    monkeypatch.setattr(cli, "_X", "[X]")
    monkeypatch.setattr(cli, "_ARROW", "->")
    return raw, stream


def test_explain_prints_the_span_escaped_when_the_console_cannot_show_it(
        tmp_path, monkeypatch):
    """#247.2 · `cli._explain` renders `{match.text!r}` — the customer's own
    prompt text, shown on purpose — and `!r` does not escape non-ASCII, so
    under a strict cp1252 stdout the message, ruleset and commitment lines all
    printed and then the span line raised UnicodeEncodeError. Reproduced at
    d57926a. The span now falls back to an ASCII escape AND says so on the
    line, so an auditor can tell the console's limit from the evidence."""
    import argparse
    from foxy_audit import introspect

    span = "email me at föx✉@example.test"
    result = introspect.ExplainResult(
        "explained", "Commitment verified.", event_id="ev-1", policy_tag="hipaa",
        ruleset_version="2026.09.1", commitment_verified=True, ruleset_verified=True,
        matches=[introspect.Match("phi.email", 12, 12 + len(span), span)])
    monkeypatch.setattr(introspect, "explain", lambda *a, **k: result)
    prompt = tmp_path / "prompt.txt"
    prompt.write_text("x", encoding="utf-8")
    args = argparse.Namespace(prompt_file=str(prompt), api_key="foxy_sk_test",
                              commitment_key="k", sidecar=None, event_id="ev-1",
                              export=str(tmp_path / "export.json"), json=False)

    raw, stream = _cp1252_stdout(monkeypatch)
    code = cli._explain(args)          # the line that used to raise
    stream.flush()
    out = raw.getvalue().decode("cp1252")

    assert code == 0
    assert "phi.email" in out
    assert "u2709" in out and chr(0x2709) not in out, "the span is escaped, not dropped"
    assert "escaped: this console cannot display the original" in out


def test_explain_prints_the_span_verbatim_when_the_console_can(tmp_path, monkeypatch):
    """CONTROL. Where the console can encode it, the evidence is shown as is
    and no escape note appears — the fallback is the console's, not the SDK's."""
    import argparse
    import io
    import sys
    from foxy_audit import introspect

    span = "email me at föx@example.test"      # cp1252 CAN encode o-umlaut
    result = introspect.ExplainResult(
        "explained", "Commitment verified.", event_id="ev-1", policy_tag="hipaa",
        ruleset_version="2026.09.1", commitment_verified=True, ruleset_verified=True,
        matches=[introspect.Match("phi.email", 12, 12 + len(span), span)])
    monkeypatch.setattr(introspect, "explain", lambda *a, **k: result)
    prompt = tmp_path / "prompt.txt"
    prompt.write_text("x", encoding="utf-8")
    args = argparse.Namespace(prompt_file=str(prompt), api_key="foxy_sk_test",
                              commitment_key="k", sidecar=None, event_id="ev-1",
                              export=str(tmp_path / "export.json"), json=False)

    raw, stream = _cp1252_stdout(monkeypatch)
    assert cli._explain(args) == 0
    stream.flush()
    out = raw.getvalue().decode("cp1252")
    assert span in out
    assert "escaped" not in out


# ── #464 items 1 and 2 · `--prompt-file -`, and a fox that may not be there ──


class _Stdin:
    """A standard input that holds bytes, as a pipe does."""

    def __init__(self, data: bytes):
        import io
        self.buffer = io.BytesIO(data)


@pytest.mark.parametrize("text, code", [
    ("What does HIPAA's minimum necessary standard require?", 0),
    ("Confirm coverage for member SSN 900-12-3456 before the procedure.", 1),
])
def test_check_reads_the_prompt_from_standard_input(monkeypatch, capsys, text, code):
    """#464 item 1 · `foxy check` said "give a prompt, or --prompt-file -", then opened a file named `-`."""
    monkeypatch.setattr(cli.sys, "stdin", _Stdin(text.encode("utf-8")))
    assert cli.main(["check", "--prompt-file", "-", "--policy", "hipaa"]) == code
    assert text not in capsys.readouterr().out, "check echoed the prompt"


def test_standard_input_reads_as_the_same_text_as_a_file(monkeypatch, tmp_path):
    """`foxy explain` hashes the prompt, so a pipe must give the very text a file gives, whatever the console's
    code page: bytes, decoded as UTF-8."""
    raw = "Patient Zoë,\r\ncafé visit, 3 €\r\n".encode("utf-8")
    path = tmp_path / "prompt.txt"
    path.write_bytes(raw)
    monkeypatch.setattr(cli.sys, "stdin", _Stdin(raw))
    assert cli._read_prompt("-") == cli._read_prompt(str(path)) == "Patient Zoë,\ncafé visit, 3 €\n"


def _free_udp_port() -> int:
    import socket
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def _doctor_green(monkeypatch, capsys, port: int):
    from foxy_audit import config
    monkeypatch.setattr(cli.requests, "post", _acked)
    monkeypatch.setattr(cli.requests, "get", lambda *a, **k: _Resp(200, {"ok": True, "count": 1}))
    monkeypatch.setattr(config, "DEFAULT_UDP_PORT", port)
    code = cli.main(["doctor", "--api-key", "foxy_sk_test", "--backend", "https://x"])
    return code, capsys.readouterr().out


class _Refusing:
    """A connected UDP socket whose receive raises what the OS raises when the far port is closed."""

    def __init__(self, error):
        self.error = error

    def connect(self, address):
        pass

    def send(self, data):
        return len(data)

    def settimeout(self, seconds):
        pass

    def recv(self, size):
        raise self.error()

    def close(self):
        pass


@pytest.mark.parametrize("error", [ConnectionResetError, ConnectionRefusedError])
def test_a_refused_signal_means_nothing_is_listening(monkeypatch, error, ping_key):
    """#464 item 2 · the refusal is the one thing that is proof: Windows raises it as a reset, Linux as a refused
    connection. Driven through a stand-in socket, because whether the OS sends the refusal is not the SDK's to
    decide: Windows rate-limits it (udp.ping_and_listen says when)."""
    import socket
    import types
    from foxy_audit import udp
    monkeypatch.setattr(udp, "socket", types.SimpleNamespace(
        socket=lambda *a, **k: _Refusing(error), AF_INET=socket.AF_INET, SOCK_DGRAM=socket.SOCK_DGRAM,
        timeout=socket.timeout))
    assert udp.ping_and_listen({"event": "probe"}, "127.0.0.1", 9) == "refused"


def test_a_signal_a_pet_receives_is_not_refused(ping_key):
    import json
    import socket
    from foxy_audit import udp
    pet = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    pet.bind(("127.0.0.1", 0))
    pet.settimeout(2)
    try:
        assert udp.ping_and_listen({"event": "probe"}, "127.0.0.1", pet.getsockname()[1]) == "not refused"
        assert json.loads(pet.recv(4096))["event"] == "probe"
    finally:
        pet.close()


def test_doctor_says_no_desktop_app_has_started_without_the_ping_key(monkeypatch, capsys):
    """#529 (1.20.0) · no key file, no signal. L40 rework 1 (R6) · it says what is known: an older app
    makes no key, and a broken file is no key either, so "no app has started" could be false."""
    monkeypatch.setattr(cli.udp, "ping_and_listen", lambda *a, **k: "no key")
    code, out = _doctor_green(monkeypatch, capsys, _free_udp_port())
    assert code == 0, out
    assert ("No ping key was found, so no signal was sent. The desktop app makes the key when "
            "version 1.20.0 or later starts. That is fine: the app is optional.") in out
    assert "No desktop app has started" not in out
    assert "No desktop pet is listening" not in out and "could not be sent" not in out


def test_doctor_says_no_pet_is_listening_only_when_the_signal_was_refused(monkeypatch, capsys):
    """A UDP send succeeds with nothing at the far end, so doctor printed "watch the fox react" with no fox
    running. Refused, it says nothing is listening, and sends nothing more."""
    monkeypatch.setattr(cli.udp, "ping_and_listen", lambda *a, **k: "refused")
    port = _free_udp_port()
    code, out = _doctor_green(monkeypatch, capsys, port)
    assert code == 0, out
    assert f"No desktop pet is listening on 127.0.0.1:{port}. That is fine" in out
    assert "watch the fox" not in out and "Local capture signal" not in out


def test_doctor_does_not_promise_a_fox_when_the_signal_was_only_not_refused(monkeypatch, capsys, ping_key):
    """Not refused is not proof of a pet, so the line says what to do if the app is open; a pet bound on the port
    gets both signals."""
    import json
    import socket
    pet = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    pet.bind(("127.0.0.1", 0))
    pet.settimeout(2)
    try:
        code, out = _doctor_green(monkeypatch, capsys, pet.getsockname()[1])
        events = [json.loads(pet.recv(4096))["event"] for _ in range(2)]
    finally:
        pet.close()
    assert code == 0, out
    assert "Sent a signal to the desktop pet. If the app is open, watch the fox react." in out
    assert "Local capture signal sent." in out
    assert events == ["evaluating", "hash_ok"]


# ── #464 item 7 · the manual's exit codes are the CLI's ──────────────────────
#
# The manual's behaviour sentences were prose no test pinned: at sale-sdk-manual rework 1 a reverted sentence,
# rebuilt, passed the whole sale-page suite, and MAIN's fact-check was the only guard. These read every
# "**Exit codes:**" statement in docs/sdk/cli.md and hold it to cli.py two ways: the codes a command's handler can
# return at all (read from its source), and, for each sentence that can be run offline, the run itself.

_CLI_MD = pathlib.Path(__file__).resolve().parents[2] / "docs" / "sdk" / "cli.md"
#: Each documented section, and the cli.py functions whose returns are its exit codes. The spool subcommands share
#: one handler, so their codes are pooled; main() adds the 2 of a refused `--backend`, its own returns only (it
#: dispatches to every handler, so following its calls would hand doctor every command's codes).
_HANDLERS = {"foxy doctor": ("_doctor", "main"), "foxy check": ("_check",), "foxy explain": ("_explain",),
             "foxy spool drain": ("_spool",), "foxy spool rekey": ("_spool",), "foxy spool compact": ("_spool",),
             "foxy inspect": ("_inspect",),   # L58
             "foxy attack": ("command",)}     # L86
#: L86 · a handler outside cli.py: `foxy attack`'s is `command` in its own package, read from there.
_HANDLER_SOURCES = {"foxy attack": pathlib.Path(cli.__file__).resolve().parent / "attack" / "__init__.py"}


def _exit_code_statements() -> dict:
    """{section: {code: the words that say when}} from every "**Exit codes:**" paragraph or list in cli.md."""
    import re
    found, section = {}, None
    lines = _CLI_MD.read_text(encoding="utf-8").splitlines()
    for i, line in enumerate(lines):
        heading = re.match(r"#{2,3} (foxy [a-z ]+)$", line)
        if heading:
            section = heading.group(1)
            continue
        if not line.startswith("**Exit codes:**"):
            continue
        rest = line[len("**Exit codes:**"):].strip()
        if rest:
            parts = re.split(r"(?=`\d`)", rest)
        else:
            parts = []
            for after in lines[i + 1:]:
                if after.startswith("- "):
                    parts.append(after[2:])
                elif parts:
                    break
        found[section] = {int(m.group(1)): part for part in parts for m in [re.match(r"`(\d)`", part)] if m}
    return found


def _handler_codes(*names, source=None) -> set:
    """Every integer a cli.py function (or one in ``source``) can return, following calls to the module's own
    functions."""
    import ast
    tree = ast.parse(pathlib.Path(source or cli.__file__).read_text(encoding="utf-8"))
    funcs = {node.name: node for node in tree.body if isinstance(node, ast.FunctionDef)}

    def codes(name, seen):
        out = set()
        for node in ast.walk(funcs[name]):
            value = node.value if isinstance(node, ast.Return) else None
            if isinstance(value, ast.Constant) and isinstance(value.value, int):
                out.add(value.value)
            elif isinstance(value, ast.IfExp):
                out |= {branch.value for branch in (value.body, value.orelse) if isinstance(branch, ast.Constant)}
            elif (isinstance(value, ast.Call) and isinstance(value.func, ast.Name) and value.func.id in funcs
                  and value.func.id not in seen and name != "main"):
                out |= codes(value.func.id, seen | {value.func.id})
        return out

    return set().union(*(codes(name, {name}) for name in names))


def test_every_command_says_its_exit_codes():
    assert set(_exit_code_statements()) == set(_HANDLERS), sorted(_exit_code_statements())


@pytest.mark.parametrize("section", sorted(_HANDLERS))
def test_a_command_can_return_exactly_the_codes_the_manual_names(section):
    """`foxy spool status` has no statement of its own (it exits 0, as the spool section says of a missing file),
    so the spool subcommands' pooled codes are their handler's."""
    documented = _exit_code_statements()[section]
    if section.startswith("foxy spool"):
        documented = set().union(*(set(codes) for name, codes in _exit_code_statements().items()
                                   if name.startswith("foxy spool")))
    assert set(documented) == _handler_codes(*_HANDLERS[section], source=_HANDLER_SOURCES.get(section)), section


def _says(section: str, code: int, words: str) -> None:
    statement = _exit_code_statements()[section][code]
    assert words in statement, f"cli.md no longer says {section} exits {code} {words!r}: {statement!r}"


def test_doctor_exits_as_the_manual_says(monkeypatch, capsys):
    from foxy_audit import config
    monkeypatch.setattr(config, "DEFAULT_UDP_PORT", _free_udp_port())
    _says("foxy doctor", 0, "nothing on this machine needs you, a key is set, and the backend accepted the test record")
    monkeypatch.setattr(cli.requests, "post", _acked)
    monkeypatch.setattr(cli.requests, "get", lambda *a, **k: _Resp(200, {"ok": True, "count": 1}))
    assert cli.main(["doctor", "--api-key", "foxy_sk_test", "--backend", "https://x"]) == 0

    _says("foxy doctor", 1, "there is no key")
    monkeypatch.delenv("FOXY_API_KEY", raising=False)
    assert cli.main(["doctor", "--backend", "https://x"]) == 1

    _says("foxy doctor", 1, "a reply that is not the backend's acknowledgement of the test record")
    monkeypatch.setattr(cli.requests, "post", lambda *a, **k: _Resp(202, {"status": "accepted"}))
    assert cli.main(["doctor", "--api-key", "foxy_sk_test", "--backend", "https://x"]) == 1

    _says("foxy doctor", 1, "the backend refuses the key")
    monkeypatch.setattr(cli.requests, "post", lambda *a, **k: _Resp(401, text="Invalid API key"))
    assert cli.main(["doctor", "--api-key", "bad", "--backend", "https://x"]) == 1

    _says("foxy doctor", 2, "a plain `http://` address to another machine")
    assert cli.main(["doctor", "--api-key", "foxy_sk_test", "--backend", "http://backend.invalid"]) == 2


def test_check_exits_as_the_manual_says(capsys):
    _says("foxy check", 0, "nothing fired")
    assert cli.main(["check", "What does the minimum necessary standard require?", "--policy", "hipaa"]) == 0
    _says("foxy check", 1, "something fired")
    assert cli.main(["check", "Member SSN 900-12-3456, please.", "--policy", "hipaa"]) == 1
    _says("foxy check", 2, "no prompt was given")
    assert cli.main(["check", "--policy", "hipaa"]) == 2


@pytest.mark.parametrize("ok, code", [(True, 0), (False, 1)])
def test_explain_exits_as_the_manual_says(ok, code, tmp_path, monkeypatch, capsys):
    from foxy_audit import introspect
    _says("foxy explain", code, "when it could answer" if ok else "when it could not")
    result = introspect.ExplainResult(
        "explained" if ok else "row_not_found", "the message", event_id="ev-1", policy_tag="hipaa",
        ruleset_version="2026.09.3", commitment_verified=ok, ruleset_verified=ok)
    assert result.ok is ok
    monkeypatch.setattr(introspect, "explain", lambda *a, **k: result)
    prompt = tmp_path / "prompt.txt"
    prompt.write_text("x", encoding="utf-8")
    assert cli.main(["explain", "--event-id", "ev-1", "--export", str(tmp_path / "export.json"),
                     "--prompt-file", str(prompt), "--commitment-key", "k"]) == code


def test_spool_drain_exits_2_with_no_key_as_the_manual_says(tmp_path, monkeypatch):
    from foxy_audit.spool import EventSpool
    _says("foxy spool drain", 2, "when no key is set")
    path = str(tmp_path / "drain.sqlite3")
    EventSpool(path)
    monkeypatch.delenv("FOXY_API_KEY", raising=False)
    monkeypatch.setenv("FOXY_SPOOL_PATH", path)
    assert cli.main(["spool", "drain"]) == 2

