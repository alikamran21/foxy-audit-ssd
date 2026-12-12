"""#529 (1.20.0) · the desktop ping proves its sender, and without the key nothing is sent.

The desktop app creates a per-user secret on its first start; the SDK signs
each datagram with HMAC-SHA-256 over its canonical JSON (``ts`` included), and
sends nothing when there is no key file. The listener's half is held by
``desktop/test_l40_signed_ping.py``.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import socket

import pytest

from foxy_audit import udp


KEY = bytes(range(32))


@pytest.fixture
def key_file(tmp_path, monkeypatch):
    path = tmp_path / "ping.key"
    monkeypatch.setattr(udp, "ping_key_path", lambda: str(path), raising=False)
    return path


@pytest.fixture
def receiver():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(2.0)
    yield sock
    sock.close()


def _expected_mac(msg: dict, key: bytes) -> str:
    body = {k: v for k, v in msg.items() if k != "mac"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=True).encode("ascii")
    return hmac.new(key, canonical, hashlib.sha256).hexdigest()


def test_no_key_file_means_no_datagram_and_no_socket(key_file, monkeypatch):
    """A socket spy, not a timing: with no key file no socket is even made."""
    made = []
    monkeypatch.setattr(udp.socket, "socket", lambda *a, **k: made.append(a) or socket.socket(*a, **k))
    assert not key_file.exists()
    assert udp.send_ping({"event": "policy_breach", "policy": "hipaa"}, "127.0.0.1", 9) is False
    assert udp.ping_and_listen({"event": "evaluating"}, "127.0.0.1", 9) == "no key"
    assert made == []


def test_a_signed_datagram_carries_the_mac_over_its_canonical_json(key_file, receiver):
    key_file.write_text(KEY.hex())
    port = receiver.getsockname()[1]
    assert udp.send_ping({"event": "policy_breach", "policy": "hipaa", "reason": "phi",
                          "rules": ["pii.ssn"], "decision": "blocked"}, "127.0.0.1", port)
    msg = json.loads(receiver.recv(udp.MAX_PACKET))
    assert isinstance(msg["ts"], float)
    assert msg["mac"] == _expected_mac(msg, KEY)
    assert msg["mac"] != _expected_mac(msg, bytes(32))


def test_the_trimmed_reason_is_signed_as_trimmed(key_file, receiver):
    key_file.write_text(KEY.hex())
    port = receiver.getsockname()[1]
    assert udp.send_ping({"event": "policy_breach", "reason": "x" * 5000}, "127.0.0.1", port)
    data = receiver.recv(udp.MAX_PACKET + 1)
    assert len(data) <= udp.MAX_PACKET
    msg = json.loads(data)
    assert msg["mac"] == _expected_mac(msg, KEY)


def test_a_changed_key_file_is_read_again(key_file, receiver):
    port = receiver.getsockname()[1]
    key_file.write_text(KEY.hex())
    assert udp.send_ping({"event": "hash_ok"}, "127.0.0.1", port)
    first = json.loads(receiver.recv(udp.MAX_PACKET))
    other = bytes(reversed(KEY))
    key_file.write_text(other.hex() + "\n")
    os.utime(key_file, ns=(1, 1))                  # a new mtime whatever the clock's grain
    assert udp.send_ping({"event": "hash_ok"}, "127.0.0.1", port)
    second = json.loads(receiver.recv(udp.MAX_PACKET))
    assert first["mac"] == _expected_mac(first, KEY)
    assert second["mac"] == _expected_mac(second, other)


@pytest.mark.parametrize("content", ["", "zz" * 32, "ab" * 16, "ab" * 33])
def test_a_key_file_that_is_not_32_bytes_of_hex_sends_nothing(key_file, content):
    key_file.write_text(content)
    assert udp.send_ping({"event": "hash_ok"}, "127.0.0.1", 9) is False


def test_the_client_sends_nothing_without_the_key(key_file, monkeypatch):
    """The decorator's own pings go through the same door."""
    from foxy_audit import FoxyClient
    sent = []
    monkeypatch.setattr(udp.socket, "socket", lambda *a, **k: sent.append(a) or socket.socket(*a, **k))
    foxy = FoxyClient(api_key="", desktop_ping=True)

    @foxy.audit(policy="hipaa", mode="block")
    def run(prompt):
        return "ok"

    run("hello")
    with pytest.raises(Exception):
        run("my ssn is 123-45-6789")
    assert sent == []



def test_each_signed_datagram_carries_its_own_nonce(key_file):
    """L40 rework 1 (R5) · two identical pings in one clock tick signed to one MAC, and the
    listener dropped the second as a replay. A random `n` in the signed body tells them apart."""
    key_file.write_text(KEY.hex())
    first = json.loads(udp._encode({"event": "hash_ok", "ts": 1.5}, KEY))
    second = json.loads(udp._encode({"event": "hash_ok", "ts": 1.5}, KEY))
    assert len(first["n"]) == 16 and int(first["n"], 16) >= 0
    assert first["n"] != second["n"] and first["mac"] != second["mac"]
    assert first["mac"] == _expected_mac(first, KEY)
