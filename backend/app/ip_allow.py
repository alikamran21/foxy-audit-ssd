"""Per-org IP allow-list matching (Phase 5 · 5K).

Restricts a workspace's DASHBOARD access (session auth) to configured IPs/CIDRs.
NOT applied to the SDK Bearer key — the SDK runs from arbitrary app IPs. An empty
allow-list means no restriction. Supports exact IPs and CIDR ranges (v4/v6).
"""

from __future__ import annotations

import ipaddress

from starlette.requests import Request


def client_ip(request: Request) -> str:
    """The caller's IP: the address uvicorn resolved. L46 · #485 · uvicorn takes it from
    X-Forwarded-For only when the peer is the one it trusts (the compose network's
    gateway, where host nginx connects from) and leaves any other peer as it is. This
    read the header itself, from whoever sent it, so a container beside the backend
    could name its own address."""
    return request.client.host if request.client else ""


def parse_allowlist(raw: str | None) -> list[str]:
    return [e.strip() for e in (raw or "").split(",") if e.strip()]


def ip_allowed(ip_str: str, allowlist: list[str]) -> bool:
    """True if ip_str matches any exact IP or CIDR in allowlist (empty → allow)."""
    if not allowlist:
        return True
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for entry in allowlist:
        try:
            if "/" in entry:
                if ip in ipaddress.ip_network(entry, strict=False):
                    return True
            elif ip == ipaddress.ip_address(entry):
                return True
        except ValueError:
            continue
    return False
