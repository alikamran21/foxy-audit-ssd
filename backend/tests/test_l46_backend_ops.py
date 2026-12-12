"""L46 · the backend lane's hermetic half (foxy-extras plans/l46-backend-ops.md and its amendment 1): #485's one
address rule, read on requests built by hand. No database, no uvicorn; the half that drives uvicorn's own proxy rule
and Postgres is tests/integration/test_l46_backend_ops.py.

#485 · `ip_allow.client_ip` took the first `X-Forwarded-For` hop whoever sent it, and uvicorn trusted every peer, so
a container on the shared Docker network could name its own address to the rate limits, the admin allow-list and
the staff chain's rows. uvicorn now trusts only the gateway nginx reaches the backend from, and the app reads the
address uvicorn resolved (`request.client.host`), which uvicorn sets from the header for that peer alone.
"""
from __future__ import annotations

import ast
from pathlib import Path

from starlette.requests import Request

APP = Path(__file__).resolve().parents[1] / "app"


def _req(*, peer=None, xff=None) -> Request:
    headers = [(b"x-forwarded-for", xff.encode())] if xff else []
    return Request({"type": "http", "method": "GET", "path": "/", "headers": headers, "client": peer})


def test_a_raw_forwarded_header_is_never_the_address():
    """What a neighbour on the network sends straight to the backend: its own socket, and a header naming someone
    else. uvicorn leaves the peer as it is for an untrusted sender, and the app must too."""
    from app import admin_audit, ip_allow
    request = _req(peer=("172.22.0.7", 41000), xff="198.51.100.7")
    assert ip_allow.client_ip(request) == "172.22.0.7"
    assert admin_audit.client_ip(request) == "172.22.0.7"


def test_the_address_is_the_one_uvicorn_resolved():
    """Through nginx, uvicorn has already put the client in the scope; both readers return it as it is."""
    from app import admin_audit, ip_allow
    request = _req(peer=("198.51.100.7", 0), xff="198.51.100.7")
    assert ip_allow.client_ip(request) == "198.51.100.7"
    assert admin_audit.client_ip(request) == "198.51.100.7"


def test_the_staff_row_keeps_its_none_and_its_cut():
    """`admin_audit.client_ip` is part of the staff chain's hash: None when nobody is known, never more than the
    column's 64 characters. A header with no peer names nobody now, so it is None too."""
    from app import admin_audit, ip_allow
    assert admin_audit.client_ip(_req()) is None
    assert admin_audit.client_ip(_req(xff="198.51.100.7")) is None
    assert admin_audit.client_ip(_req(peer=("a" * 70, 0))) == "a" * 64
    assert ip_allow.client_ip(_req()) == ""


def test_no_app_module_names_the_forwarded_header():
    """The header is uvicorn's to read, for the one peer it trusts; app code that reads it again re-opens #485."""
    found = []
    for path in sorted(APP.rglob("*.py")):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) \
                    and node.value.strip().lower() == "x-forwarded-for":
                found.append(f"{path.relative_to(APP).as_posix()}:{node.lineno}")
    assert not found, f"app code reads X-Forwarded-For itself: {found}"
