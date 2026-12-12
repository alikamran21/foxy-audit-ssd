"""IP allow-list guard for the admin sub-app ("site 3").

Runs OUTERMOST on the admin app, so a request from a non-allowed network is
rejected with 403 BEFORE any auth or routing. An empty allow-list (the dev
default) allows everything; in prod, restrict admin.foxyaudit.com to office/VPN
ranges. This is defense-in-depth ON TOP of require_staff — never a replacement.

Fail-open on an empty list is deliberate (staff login + MFA is always required,
and a fail-closed default could lock every operator out), but it must not be
SILENT: when the list is empty in prod we log a one-time WARNING at startup so an
unset allow-list is a visible choice, not an accident.
"""

from __future__ import annotations

import logging

import ipaddress

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse

from .. import ip_allow
from ..config import get_settings

log = logging.getLogger("foxy.admin_guard")

#: L33 · #617 · the machine word beside the refusal's sentence, for a caller that keys on it rather than on the words
ADDRESS_NOT_ALLOWED_CODE = "address_not_allowed"


def refusal_sentence(client: str) -> str:
    """#617 · what a refused staff member reads: that it is their network address, and the two ways on. The address
    is named only when it parses as one (the canonical spelling), so nothing a caller sent is echoed as it came."""
    try:
        named = f" ({ipaddress.ip_address(client)})"
    except ValueError:
        named = ""
    return (f"This network address{named} is not allowed to reach the Foxy Audit staff console. Connect from an "
            "allowed office or VPN network, or ask whoever runs Foxy's servers to add it to the staff allow-list.")


class AdminIPAllowlistMiddleware(BaseHTTPMiddleware):
    def __init__(self, app):
        super().__init__(app)
        # One-time visibility: prod with no allow-list = admin IP-restriction OFF.
        if get_settings().is_prod and not get_settings().get_admin_ip_allowlist():
            log.warning("ADMIN_IP_ALLOWLIST is empty in prod: the admin app accepts "
                        "requests from ANY IP (staff login + MFA still required). Set "
                        "ADMIN_IP_ALLOWLIST to office/VPN ranges to restrict it.")

    async def dispatch(self, request: Request, call_next):
        allow = get_settings().get_admin_ip_allowlist()
        if allow:
            # The address uvicorn resolved, trusting only the gateway nginx connects from (L46 · #485).
            client = ip_allow.client_ip(request)   # L33 rework 1 · R5 · the one lookup the customer side reads
            # L33 · #617 · matched as the customer side's allow-list is (`ip_allow.ip_allowed`): exact addresses and
            # CIDR ranges, v4 and v6, by value, so an office's /24 admits its people and `2001:db8::1` matches
            # `2001:0db8:0:0:0:0:0:1`. It compared strings, so a range refused everyone in it.
            if not ip_allow.ip_allowed(client, allow):
                # in words, never a bare "Forbidden": a page load gets the sentence, an API call the console's
                # `{"detail": ...}` shape (its sign-in and its pages show `detail`)
                sentence = refusal_sentence(client)
                if "text/html" in request.headers.get("accept", ""):
                    return PlainTextResponse(sentence, status_code=403)
                return JSONResponse({"detail": sentence, "code": ADDRESS_NOT_ALLOWED_CODE}, status_code=403)
        return await call_next(request)
