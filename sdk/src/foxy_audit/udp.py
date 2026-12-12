"""Best-effort local UDP ping to the desktop fox companion.

Speaks the exact protocol of the desktop app's sdk_bridge listener:
a JSON datagram (<= 4096 bytes) sent to 127.0.0.1:9999, with an `event` of
"evaluating" (grading pending — fired instantly), "policy_breach", or the legacy
"hash_ok". This is purely cosmetic ambient feedback (the fox reacts); the
authoritative record is the HTTP-written
ledger row, so packet loss here is harmless. The whole send is wrapped so it
can never raise into the SDK or the host application.

#529 (1.20.0) · EVERY DATAGRAM IS SIGNED, AND WITHOUT THE KEY NOTHING IS SENT.
The desktop app creates a per-user secret on its first start
(:func:`ping_key_path`, 32 random bytes as hex, readable and writable by that
user only) and never sends it anywhere. Each datagram carries ``mac``: the
HMAC-SHA-256 under that secret of the datagram's canonical JSON
(:func:`canonical`: everything but ``mac``, its ``ts`` and a random nonce ``n``
included). The listener
drops a datagram whose MAC fails, whose ``ts`` is more than 30 s from its clock,
or whose MAC it has seen inside that window. No key file means no ping key was
found: the desktop app makes it when version 1.20.0 or later starts, and with
none nothing would believe a ping, so the SDK sends nothing, which also ends
pings from servers.

THE LIMIT, STATED: a secret in a file the user can read stops other users'
processes, not malware running as the same user.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import socket
import time
from pathlib import Path

MAX_PACKET = 4096  # must match sdk_bridge.MAX_PACKET_SIZE
#: The secret's length in bytes; the file holds it as hex.
PING_KEY_BYTES = 32

#: path -> ((st_ino, st_size, st_mtime_ns), key or None). The file is read again
#: only when one of the three changes, so a ping costs one ``stat``.
_key_cache: dict[str, tuple] = {}


def ping_key_path() -> str:
    """Where the desktop app keeps the ping secret: ``~/.foxy_audit/ping.key``,
    in its own folder beside its chat history. ``sdk_bridge.ping_key_path`` in
    the desktop app names the same file."""
    return str(Path.home() / ".foxy_audit" / "ping.key")


def read_ping_key(path: str | None = None) -> bytes | None:
    """The secret, or ``None`` when there is no usable key file. Never raises."""
    path = path or ping_key_path()
    try:
        st = os.stat(path)
    except OSError:
        _key_cache.pop(path, None)
        return None
    signature = (st.st_ino, st.st_size, st.st_mtime_ns)
    cached = _key_cache.get(path)
    if cached is not None and cached[0] == signature:
        return cached[1]
    try:
        with open(path, "rb") as handle:
            key = bytes.fromhex(handle.read().decode("ascii").strip())
    except (OSError, ValueError):
        key = None
    if key is not None and len(key) != PING_KEY_BYTES:
        key = None
    _key_cache[path] = (signature, key)
    return key


def canonical(msg: dict) -> bytes:
    """The bytes the MAC covers: ``msg`` without ``mac``, keys sorted, no spaces,
    ASCII only. The listener derives them again from the JSON it parsed."""
    body = {k: v for k, v in msg.items() if k != "mac"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def mac(msg: dict, key: bytes) -> str:
    """HMAC-SHA-256 of :func:`canonical` under ``key``, as hex."""
    return hmac.new(key, canonical(msg), hashlib.sha256).hexdigest()


def _encode(payload: dict, key: bytes) -> bytes | None:
    """The signed datagram for ``payload``, or ``None`` when it cannot fit.

    Always stamps `ts`. If the encoded payload exceeds the listener's 4096-byte
    limit, the `reason` field (if present) is trimmed, and the datagram signed
    again as trimmed.
    """
    msg = {k: v for k, v in payload.items() if k != "mac"}
    msg.setdefault("ts", time.time())
    # L40 rework 1 (R5) · a nonce, so two identical pings in one clock tick do
    # not sign alike: the listener's replay check keys on the MAC.
    msg["n"] = secrets.token_hex(8)
    msg["mac"] = mac(msg, key)
    data = json.dumps(msg).encode("utf-8")
    if len(data) > MAX_PACKET and isinstance(msg.get("reason"), str):
        overflow = len(data) - MAX_PACKET
        msg["reason"] = msg["reason"][: max(0, len(msg["reason"]) - overflow - 1)]
        msg["mac"] = mac(msg, key)
        data = json.dumps(msg).encode("utf-8")
    if len(data) > MAX_PACKET:
        return None  # still too big (no reason field to trim): drop it
    return data


def send_ping(payload: dict, host: str = "127.0.0.1", port: int = 9999) -> bool:
    """Fire a single UDP datagram. Returns True when it was sent, False otherwise.

    SENT IS NOT RECEIVED. A UDP send succeeds whether or not anything is bound
    at the far end, so True says nothing about the fox. `foxy doctor`, which
    has to say, uses :func:`ping_and_listen`. #529 · no key file, no send.
    """
    try:
        key = read_ping_key()
        if key is None:
            return False
        data = _encode(payload, key)
        if data is None:
            return False
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.sendto(data, (host, port))
        finally:
            sock.close()
        return True
    except Exception:
        return False


def ping_and_listen(payload: dict, host: str = "127.0.0.1", port: int = 9999,
                    wait: float = 0.25) -> str:
    """#464 item 2 · :func:`send_ping` that also says whether the send was refused.

    ``"refused"``, ``"not refused"``, ``"not sent"`` or (#529) ``"no key"``: no
    ping key was found (the desktop app makes it when version 1.20.0 or later
    starts), so nothing is sent. `foxy doctor` printed
    "watch the fox react" whenever the send succeeded, which is always, fox or
    no fox. Sent from a CONNECTED socket, the datagram draws the host's "port
    unreachable" when nothing is bound there, and the next receive raises it:
    ConnectionResetError on Windows, ConnectionRefusedError elsewhere. The
    desktop app never answers, so a pet that is listening shows as ``wait``
    running out.

    ``"refused"`` is proof that nothing is listening. ``"not refused"`` is not
    proof that anything is: a firewall can drop the refusal from another host,
    and Windows rate-limits its refusals even on this one. Measured on
    2026-10-05, after the SDK suite's thousands of pings to the closed default
    port, a send to any closed port went unrefused for minutes; Linux exempts
    loopback from that limit. The wait is why only `foxy doctor` calls this:
    an audited call must not spend a quarter of a second on the fox.
    """
    try:
        key = read_ping_key()
        if key is None:
            return "no key"
        data = _encode(payload, key)
        if data is None:
            return "not sent"
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect((host, port))
            sock.send(data)
            sock.settimeout(wait)
            try:
                sock.recv(1)
            except (ConnectionResetError, ConnectionRefusedError):
                return "refused"
            except socket.timeout:
                pass  # the wait ran out: nothing refused it
        finally:
            sock.close()
        return "not refused"
    except Exception:
        return "not sent"
