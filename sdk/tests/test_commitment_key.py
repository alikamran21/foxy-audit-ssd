"""#460 · the SDK keeps its own commitment key, and says so loudly when the key is the API key.

The owner's decision of 2026-10-05, "(b) with (c)". A commitment is HMAC-SHA-256 under the commitment key, and until
1.18.0 that key defaulted to the API key, which every request carries to Foxy as its bearer token: whoever held it
could test guesses against a commitment of short text. Now, in order: `commitment_key=`, `FOXY_COMMITMENT_KEY`, the
key file (read, or made once, beside the spool), and only when that file can be neither, the API key, with a
warning. A key equal to the API key always warns. Old records keep the key they were made with: `foxy explain`
tries every key it can find.
"""
from __future__ import annotations

import logging
import os
import pathlib
import subprocess
import sys

import pytest

from foxy_audit import cli, client as client_module, dispatch, hashing, introspect, sidecar
from foxy_audit.client import FoxyClient

API_KEY = "foxy_sk_commitment_key_test"
SRC = pathlib.Path(__file__).resolve().parents[1] / "src"


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    for name in ("FOXY_COMMITMENT_KEY", "FOXY_COMMITMENT_KEY_FILE", "FOXY_API_KEY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(client_module, "_warned_key_created", set())
    monkeypatch.setattr(client_module, "_warned_key_fallback", set())
    monkeypatch.setattr(client_module, "_warned_key_equal", [False])


def _client(tmp_path, **kwargs):
    return FoxyClient(api_key=kwargs.pop("api_key", API_KEY), endpoint="https://ledger.example.test",
                      desktop_ping=False, spool_path=str(tmp_path / "spool.sqlite3"), **kwargs)


def _sent(monkeypatch, client):
    captured = []
    monkeypatch.setattr(dispatch, "submit", lambda cfg, payload, wait=False: captured.append(payload))
    client.log_interaction("the prompt", "the answer", "default")
    return captured[-1]


# ── D2 · the file ────────────────────────────────────────────────────────────

def test_the_key_file_is_made_once_beside_the_spool(tmp_path):
    first = _client(tmp_path)
    path = tmp_path / sidecar.KEY_FILE_NAME
    assert path.exists(), "no key file beside the spool"
    key = path.read_text(encoding="ascii").strip()
    assert len(key) == 64 and int(key, 16) >= 0
    assert first.cfg.commitment_key == key
    second = _client(tmp_path)
    assert second.cfg.commitment_key == key and path.read_text(encoding="ascii").strip() == key
    assert sorted(p.name for p in tmp_path.iterdir() if "commitment" in p.name) == [sidecar.KEY_FILE_NAME], (
        "a temporary file was left behind")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file mode")
def test_only_its_owner_can_read_the_key_file_on_posix(tmp_path):
    _client(tmp_path)
    assert (tmp_path / sidecar.KEY_FILE_NAME).stat().st_mode & 0o777 == 0o600


@pytest.mark.skipif(sys.platform != "win32", reason="the Windows DACL")
def test_only_its_owner_can_read_the_key_file_on_windows(tmp_path):
    """The spool's own rule: a protected DACL with one entry, the user who owns it. Read back with icacls."""
    _client(tmp_path)
    out = subprocess.run(["icacls", str(tmp_path / sidecar.KEY_FILE_NAME)], capture_output=True, text=True,
                         check=True).stdout
    aces = [line.strip().lower() for line in out.splitlines()[:-1] if line.strip()]
    aces[0] = aces[0][len(str(tmp_path / sidecar.KEY_FILE_NAME)):].strip()
    me = subprocess.run(["whoami"], capture_output=True, text=True, check=True).stdout.strip().lower()
    assert aces == [f"{me}:(f)"], out


def test_the_file_is_owner_only_before_it_has_its_name(tmp_path, monkeypatch):
    """iris-b11 falsification · the owner-only rule is applied to the temporary file, while the key file's name does
    not exist yet, so no reader ever finds it open. On POSIX the 0600 it is created with would hide the call going;
    this sees the call itself, on every platform."""
    path = tmp_path / sidecar.KEY_FILE_NAME
    seen, real = [], sidecar._owner_only
    monkeypatch.setattr(sidecar, "_owner_only",
                        lambda p, made_here: (seen.append((pathlib.Path(p).name, made_here, path.exists())),
                                              real(p, made_here)))
    sidecar.load_or_create_key(str(path))
    assert [(name.startswith(f".{sidecar.KEY_FILE_NAME}.") and name.endswith(".tmp"), made, exists)
            for name, made, exists in seen] == [(True, True, False)], seen


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file mode")
def test_the_file_is_created_0600_not_chmodded_to_it(tmp_path, monkeypatch):
    """iris-b11 falsification · with the owner-only rule taken away, the mode the file is created with must already
    be 0600: there is no moment when it is readable by others."""
    monkeypatch.setattr(sidecar, "_owner_only", lambda p, made_here: None)
    path = tmp_path / sidecar.KEY_FILE_NAME
    sidecar.load_or_create_key(str(path))
    assert path.stat().st_mode & 0o777 == 0o600


def test_an_existing_key_file_is_brought_back_to_owner_only(tmp_path):
    """iris-b11 falsification · a key file someone opened up (a restore, a copy) is closed again when it is read."""
    path = tmp_path / sidecar.KEY_FILE_NAME
    path.write_text("e" * 64 + "\n", encoding="ascii")
    if sys.platform == "win32":
        subprocess.run(["icacls", str(path), "/grant", "*S-1-1-0:(R)"], capture_output=True, check=True)
    else:
        path.chmod(0o644)
    assert _client(tmp_path).cfg.commitment_key == "e" * 64
    if sys.platform == "win32":
        out = subprocess.run(["icacls", str(path)], capture_output=True, text=True, check=True).stdout
        assert "everyone" not in out.lower() and "s-1-1-0" not in out.lower(), out
    else:
        assert path.stat().st_mode & 0o777 == 0o600


def test_a_key_file_found_on_disk_is_not_claimed_as_made_here(tmp_path, monkeypatch):
    """iris-b11 · the spool's C2. A file this process found keeps the spool's rules: on Windows it is not entered as
    one this process made, so an elevated process cannot rewrite another account's elevated key file. The file it
    makes is entered, as a spool it creates is."""
    from foxy_audit import spool
    monkeypatch.setattr(spool, "_created_here", {})
    found = tmp_path / "found" / sidecar.KEY_FILE_NAME
    found.parent.mkdir()
    found.write_text("e" * 64 + "\n", encoding="ascii")
    sidecar.load_or_create_key(str(found))
    assert str(found) not in spool._created_here
    sidecar.load_or_create_key(str(tmp_path / "made" / sidecar.KEY_FILE_NAME))
    if sys.platform == "win32":
        assert [pathlib.Path(p).name.endswith(".tmp") for p in spool._created_here] == [True], spool._created_here
    else:
        assert spool._created_here == {}, "POSIX keeps no such register"


def test_a_process_that_loses_the_race_reads_the_winners_key(tmp_path, monkeypatch):
    """iris-b11 falsification · the race, made certain. Six processes started together mostly ran one after another
    on this laptop and under Linux, so a version that REPLACED the file passed the race test above. Here the other
    process wins at the worst moment: after this one found no file and wrote its own, before it names it."""
    path = tmp_path / sidecar.KEY_FILE_NAME
    winner = "f" * 64
    real = sidecar._owner_only

    def other_process_wins(p, made_here):
        real(p, made_here)
        if made_here:
            path.write_text(winner + "\n", encoding="ascii")

    monkeypatch.setattr(sidecar, "_owner_only", other_process_wins)
    assert sidecar.load_or_create_key(str(path)) == (winner, False)
    assert path.read_text(encoding="ascii").strip() == winner
    assert [p.name for p in tmp_path.iterdir()] == [sidecar.KEY_FILE_NAME], "a temporary file was left behind"


def test_a_file_made_between_the_two_looks_is_read_not_called_damaged(tmp_path, monkeypatch):
    """iris-b11 falsification · the other race. This process looks and finds no file; the other process links its
    file into place; this one then sees a file. That file is whole (it is only ever linked in), so it is read, not
    called damaged: calling it damaged sent a process starting beside another to the API key. Under load the six
    racers above hit this once in a run of the battery."""
    path = tmp_path / sidecar.KEY_FILE_NAME
    winner = "d" * 64
    real, looks = sidecar.read_key, []

    def first_look_just_misses(p):
        looks.append(p)
        if len(looks) == 1:
            path.write_text(winner + "\n", encoding="ascii")
            return None
        return real(p)

    monkeypatch.setattr(sidecar, "read_key", first_look_just_misses)
    assert sidecar.load_or_create_key(str(path)) == (winner, False)
    assert path.read_text(encoding="ascii").strip() == winner


_RACER = r"""
import sys, time
sys.path.insert(0, sys.argv[1])
from foxy_audit import sidecar
while time.time() < float(sys.argv[3]):
    pass
key, created = sidecar.load_or_create_key(sys.argv[2])
print(key, created)
"""


def test_processes_racing_to_make_it_end_with_one_key(tmp_path):
    """Six processes start at the same instant on a path with no file. Exactly one makes it; all read its key."""
    import time
    path = tmp_path / "shared" / sidecar.KEY_FILE_NAME
    start = time.time() + 2.0
    racers = [subprocess.Popen([sys.executable, "-c", _RACER, str(SRC), str(path), str(start)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) for _ in range(6)]
    results = [racer.communicate(timeout=60) for racer in racers]
    assert all(racer.returncode == 0 for racer in racers), results
    lines = [out.split() for out, _ in results]
    keys = {key for key, _ in lines}
    assert len(keys) == 1, f"the racers ended with {len(keys)} keys"
    assert [created for _, created in lines].count("True") == 1, lines
    assert path.read_text(encoding="ascii").strip() == keys.pop()
    assert [p.name for p in path.parent.iterdir()] == [sidecar.KEY_FILE_NAME], "a temporary file was left behind"


# ── D1 · the order ───────────────────────────────────────────────────────────

def test_a_key_named_in_code_wins_over_everything(tmp_path, monkeypatch):
    monkeypatch.setenv("FOXY_COMMITMENT_KEY", "from-the-environment")
    client = _client(tmp_path, commitment_key="from-code")
    assert client.cfg.commitment_key == "from-code"
    assert not (tmp_path / sidecar.KEY_FILE_NAME).exists(), "a key was named, yet a key file was made"


def test_the_environment_wins_over_the_key_file(tmp_path, monkeypatch):
    (tmp_path / sidecar.KEY_FILE_NAME).write_text("a" * 64, encoding="ascii")
    monkeypatch.setenv("FOXY_COMMITMENT_KEY", "from-the-environment")
    assert _client(tmp_path).cfg.commitment_key == "from-the-environment"


def test_the_key_file_wins_over_the_api_key(tmp_path):
    (tmp_path / sidecar.KEY_FILE_NAME).write_text("b" * 64 + "\n", encoding="ascii")
    assert _client(tmp_path).cfg.commitment_key == "b" * 64


def test_the_key_file_can_be_moved_by_code_and_by_the_environment(tmp_path, monkeypatch):
    by_code = tmp_path / "keys" / "code.key"
    assert _client(tmp_path, commitment_key_path=str(by_code)).cfg.commitment_key == by_code.read_text(
        encoding="ascii").strip()
    by_env = tmp_path / "keys" / "env.key"
    monkeypatch.setenv("FOXY_COMMITMENT_KEY_FILE", str(by_env))
    assert _client(tmp_path).cfg.commitment_key == by_env.read_text(encoding="ascii").strip()
    assert not (tmp_path / sidecar.KEY_FILE_NAME).exists()


def test_the_default_never_uses_the_api_key(tmp_path, monkeypatch):
    """With a key file, a commitment is the HMAC under that file's key, and not the one under the API key."""
    client = _client(tmp_path)
    payload = _sent(monkeypatch, client)
    key = (tmp_path / sidecar.KEY_FILE_NAME).read_text(encoding="ascii").strip()
    assert payload["prompt_hash"] == hashing.commitment_hex("the prompt", key)
    assert payload["prompt_hash"] != hashing.commitment_hex("the prompt", API_KEY)
    assert payload["commitment_alg"] == "hmac-sha256"


def test_a_client_that_sends_nothing_writes_no_key_file(tmp_path, monkeypatch):
    """No API key: nothing is sent, the digests stay plain, and nothing is written to disk, as before."""
    receipts = []
    client = _client(tmp_path, api_key="", on_event=receipts.append)
    client.log_interaction("the prompt", "the answer", "default")
    assert receipts[-1]["commitment_alg"] == "sha256-legacy"
    assert not (tmp_path / sidecar.KEY_FILE_NAME).exists()


# ── D3 · (c), the warnings ───────────────────────────────────────────────────

def _unwritable(tmp_path) -> pathlib.Path:
    """A key path no process can create: its folder is a file."""
    blocker = tmp_path / "a-file-not-a-folder"
    blocker.write_text("x", encoding="ascii")
    return blocker / sidecar.KEY_FILE_NAME


def test_an_unusable_location_falls_back_to_the_api_key_and_says_so_from_the_environment(
        tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("FOXY_COMMITMENT_KEY_FILE", str(_unwritable(tmp_path)))
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        client = _client(tmp_path)
    assert client.cfg.commitment_key == API_KEY
    assert "can be neither read nor created" in caplog.text
    assert "your commitment key is your API key" in caplog.text


def test_an_unusable_location_given_in_code_raises(tmp_path):
    with pytest.raises(OSError):
        _client(tmp_path, commitment_key_path=str(_unwritable(tmp_path)))


def test_a_damaged_key_file_given_in_code_is_named_as_such(tmp_path):
    """iris-b11 falsification · the link alone would refuse to replace it too, so a test of the file's bytes could
    not see the check go. What the check adds is the reason the code door raises with."""
    damaged = tmp_path / "elsewhere" / sidecar.KEY_FILE_NAME
    damaged.parent.mkdir()
    damaged.write_text("not a key\n", encoding="ascii")
    with pytest.raises(OSError, match="holds no commitment key"):
        _client(tmp_path, commitment_key_path=str(damaged))
    assert damaged.read_text(encoding="ascii") == "not a key\n"


def test_strict_mode_refuses_to_start_on_the_api_key(tmp_path, monkeypatch):
    """iris-b12 item 1 · `audit_required=True` in code, and the key file can be neither read nor made: the client
    does not start, and the error says why and how to fix it."""
    monkeypatch.setenv("FOXY_COMMITMENT_KEY_FILE", str(_unwritable(tmp_path)))
    with pytest.raises(OSError) as raised:
        _client(tmp_path, audit_required=True)
    text = str(raised.value)
    assert "audit_required=True" in text and "can be neither read nor created" in text
    assert "FOXY_COMMITMENT_KEY" in text and "commitment_key_path=" in text
    assert API_KEY not in text


def test_strict_mode_starts_when_the_key_file_works(tmp_path):
    client = _client(tmp_path, audit_required=True)
    assert client.cfg.commitment_key and client.cfg.commitment_key != API_KEY


def test_strict_mode_by_the_environment_logs_an_error_and_keeps_going(tmp_path, monkeypatch, caplog):
    """R3b: FOXY_AUDIT_REQUIRED, the env door, never raises. It logs the fallback as an ERROR and runs on the API
    key, with audit_required still on."""
    monkeypatch.setenv("FOXY_AUDIT_REQUIRED", "1")
    monkeypatch.setenv("FOXY_COMMITMENT_KEY_FILE", str(_unwritable(tmp_path)))
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        client = _client(tmp_path)
    assert client.cfg.commitment_key == API_KEY and client.cfg.audit_required
    errors = [r for r in caplog.records if r.levelno == logging.ERROR and "commitment key file" in r.getMessage()]
    assert len(errors) == 1 and "FOXY_AUDIT_REQUIRED is on" in errors[0].getMessage(), caplog.text


def test_without_strict_mode_the_fallback_is_a_warning(tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("FOXY_COMMITMENT_KEY_FILE", str(_unwritable(tmp_path)))
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        client = _client(tmp_path)
    assert client.cfg.commitment_key == API_KEY
    fallback = [r for r in caplog.records if "commitment key file" in r.getMessage()]
    assert [r.levelno for r in fallback] == [logging.WARNING], caplog.text


def test_strict_mode_keeps_a_named_key_equal_to_the_api_key_a_warning(tmp_path, caplog):
    """Strict mode is about the fallback. A key named in code is the caller's choice, warned as before.
    L40 rework 1 (R7) · an API key of the real length (`foxy_sk_` and 48 hex): strict mode now also refuses a
    hand-set key under 32 characters, and this file's short API_KEY is one."""
    real = "foxy_sk_" + "c" * 48
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        client = _client(tmp_path, api_key=real, audit_required=True, commitment_key=real)
    assert client.cfg.commitment_key == real
    assert "your commitment key is your API key" in caplog.text


def test_a_key_file_that_holds_no_key_is_never_overwritten(tmp_path, caplog):
    damaged = tmp_path / sidecar.KEY_FILE_NAME
    damaged.write_text("not a key\n", encoding="ascii")
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        client = _client(tmp_path)
    assert damaged.read_text(encoding="ascii") == "not a key\n", "a damaged key file was replaced"
    assert client.cfg.commitment_key == API_KEY
    assert "your commitment key is your API key" in caplog.text


def test_a_named_key_equal_to_the_api_key_warns_once_per_process(tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("FOXY_COMMITMENT_KEY", API_KEY)
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        _client(tmp_path)
        _client(tmp_path)
    assert caplog.text.count("your commitment key is your API key") == 1


def test_a_different_named_key_does_not_warn(tmp_path, monkeypatch, caplog):
    monkeypatch.setenv("FOXY_COMMITMENT_KEY", "a-key-foxy-never-sees")
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        _client(tmp_path)
    assert "commitment key" not in caplog.text


def test_making_the_key_file_warns_once_and_names_it(tmp_path, caplog):
    with caplog.at_level(logging.WARNING, logger="foxy_audit"):
        _client(tmp_path)
        _client(tmp_path)
    path = str(tmp_path / sidecar.KEY_FILE_NAME)
    assert caplog.text.count("made a new commitment key at") == 1
    assert path in caplog.text and "Back this file up" in caplog.text
    assert (tmp_path / sidecar.KEY_FILE_NAME).read_text(encoding="ascii").strip() not in caplog.text, (
        "the key itself was logged")


# ── foxy doctor ──────────────────────────────────────────────────────────────

def _notice(capsys, **cfg) -> str:
    from foxy_audit.config import FoxyConfig
    cli._commitment_key_notice(FoxyConfig(**cfg))
    return capsys.readouterr().out


def test_doctor_says_when_the_key_is_the_api_key(capsys):
    out = _notice(capsys, api_key=API_KEY, commitment_key=API_KEY)
    assert "Commitment key: your API key" in out


def test_doctor_says_where_the_key_file_is_and_to_back_it_up(tmp_path, capsys):
    path = tmp_path / sidecar.KEY_FILE_NAME
    out = _notice(capsys, api_key=API_KEY, spool_path=str(tmp_path / "spool.sqlite3"))
    assert "none yet" in out and str(path) in out and "Back that file up" in out
    assert not path.exists(), "doctor made the key file"
    path.write_text("c" * 64, encoding="ascii")
    out = _notice(capsys, api_key=API_KEY, spool_path=str(tmp_path / "spool.sqlite3"))
    assert f"the key file at {path}" in out and "Back it up" in out
    assert "c" * 64 not in out, "doctor printed the key"
    path.write_text("damaged", encoding="ascii")
    out = _notice(capsys, api_key=API_KEY, spool_path=str(tmp_path / "spool.sqlite3"))
    assert "holds no key" in out and "your API key" in out


def test_doctor_prints_the_notice_and_its_exit_code_does_not_move(tmp_path, monkeypatch, capsys):
    class _Resp:
        def __init__(self, status=202, payload=None):
            self.status_code, self._payload, self.text = status, payload or {}, ""

        def json(self):
            return self._payload

    monkeypatch.setattr(cli.requests, "post", lambda *a, **k: _Resp(202, {"receipts": [
        {"event_id": e.get("event_id"), "status": "accepted"} for e in k["json"]]}))
    monkeypatch.setattr(cli.requests, "get", lambda *a, **k: _Resp(200, {"ok": True, "count": 1}))
    monkeypatch.setenv("FOXY_COMMITMENT_KEY", API_KEY)
    assert cli.main(["doctor", "--api-key", API_KEY, "--backend", "https://x"]) == 0
    assert "Commitment key: your API key" in capsys.readouterr().out


# ── D5 · old records ─────────────────────────────────────────────────────────

def _row(event_id, prompt, key):
    return {"logs": [{"event_id": event_id, "prompt_hash": hashing.commitment_hex(prompt, key),
                      "commitment_alg": "hmac-sha256", "policy_tag": "default", "event_metadata": None}]}


def test_explain_proves_a_new_record_and_an_old_one_with_the_keys_it_finds(tmp_path):
    """A record made under the key file, and one made under the API key before 1.18.0: given every key it can
    find, as `foxy explain` gives them, each is proved, and a wrong prompt is still a mismatch."""
    file_key = "d" * 64
    for event_id, key in (("ev-new", file_key), ("ev-old", API_KEY)):
        result = introspect.explain("the prompt", event_id, _row(event_id, "the prompt", key), [file_key, API_KEY])
        assert result.commitment_verified is True, (event_id, result.status, result.message)
    wrong = introspect.explain("another prompt", "ev-new", _row("ev-new", "the prompt", file_key),
                               [file_key, API_KEY])
    assert wrong.status == "hash_mismatch"


def test_foxy_explain_hands_over_the_key_file(tmp_path, monkeypatch):
    """The CLI's keys, in the SDK's order: --commitment-key, FOXY_COMMITMENT_KEY, the key file, the API key."""
    seen = []
    monkeypatch.setattr(introspect, "explain", lambda *a, **k: seen.append(k["commitment_key"]) or
                        introspect.ExplainResult("row_not_found", "x"))
    (tmp_path / sidecar.KEY_FILE_NAME).write_text("e" * 64, encoding="ascii")
    monkeypatch.setenv("FOXY_SPOOL_PATH", str(tmp_path / "spool.sqlite3"))
    monkeypatch.setenv("FOXY_COMMITMENT_KEY", "from-env")
    prompt = tmp_path / "prompt.txt"
    prompt.write_text("x", encoding="utf-8")
    cli.main(["explain", "--event-id", "ev", "--export", str(tmp_path / "e.json"), "--prompt-file", str(prompt),
              "--api-key", API_KEY, "--commitment-key", "from-flag"])
    assert seen == [["from-flag", "from-env", "e" * 64, API_KEY]]
    assert not (tmp_path / "missing.key").exists()
