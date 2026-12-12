"""Outbound-URL safety: refuse customer-supplied URLs that point inside (#367).

Two customer-controlled URLs are fetched by this backend from inside the compose
network — the policy's ``notify_webhook_url`` (``org_notifications``) and an SSO
connection's OIDC issuer plus the endpoints its discovery document names
(``oidc``). From there Postgres, the worker, the admin API and, on a cloud VM,
the metadata service at ``169.254.169.254`` are all one hop away. ``https://``
alone excludes none of them: ``https://127.0.0.1``, ``https://[::1]``,
``https://10.0.0.1`` and a public name that *resolves* to a private address all
begin with it.

One function, ``assert_public_http_url``, dependency-free (``ipaddress``,
``socket``, ``urllib.parse``). It is called twice per URL, on purpose:

* at **write time** (``routers/policies.py``, ``routers/sso.py``) so the
  customer gets a 422 with a reason instead of a webhook that silently never
  fires; and
* at **fetch time** (``org_notifications``, ``oidc.discover``,
  ``oidc.exchange_code``) because DNS can change between the two — a name that
  resolved publicly at save time may resolve to ``10.0.0.5`` at send time.
  Fetch time is the control; write time is the courtesy.

Residual, stated plainly: the fetch-time check resolves the name and then the
HTTP client resolves it again to connect. A record with a TTL of zero that
flips between those two lookups still gets through; closing that needs egress
control at the network layer (compose / nginx), which is tracked separately.

Rules (each refusal is a ``ValueError`` whose message a 422 can carry verbatim):

* scheme ``https`` — ``http`` only where the caller passes ``https_only=False``
  (no current caller does; there is no loopback carve-out and no flag for one);
* no userinfo (``https://user:pw@host`` is the classic parser-confusion trick);
* port 443 only (or 80 for http): a non-standard port on a customer URL is far
  more often ``:5432`` / ``:6379`` / ``:8001`` than a legitimate receiver;
* hostname must not be ``localhost`` / ``*.localhost`` / ``*.internal`` (which
  covers ``metadata.google.internal``) and must contain a dot — a single label
  is a compose service name or a search-domain hit, never a public host;
* an IP literal, and **every address the name resolves to**, must be globally
  routable: not private, loopback, link-local, multicast, reserved or
  unspecified — v4 and v6, and a v6 address carrying an embedded v4
  (v4-mapped ``::ffff:10.0.0.1``, 6to4 ``2002:0a00:0001::``, Teredo,
  NAT64 ``64:ff9b::0a00:0001``) is judged by that v4 too;
* a name that does not resolve is refused: an unresolvable webhook is not a
  working webhook, and refusing is the only answer that cannot be wrong.
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import SplitResult, urlsplit

__all__ = ["assert_public_http_url"]

_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _resolve(host: str) -> list[str]:
    """Every address ``host`` resolves to, both families. Tests replace this."""
    infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    return [info[4][0] for info in infos]


def _embedded_v4(addr: ipaddress.IPv6Address) -> ipaddress.IPv4Address | None:
    if addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    if addr.sixtofour is not None:
        return addr.sixtofour
    if addr.teredo is not None:
        return addr.teredo[1]                 # (server, client) — client is the host
    if addr in _NAT64:
        return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    return None


def _is_public(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Globally routable and nothing else. ``is_global`` alone is not enough:
    on 3.13/3.14 multicast reads ``is_global=True`` and so does NAT64."""
    if isinstance(addr, ipaddress.IPv6Address):
        inner = _embedded_v4(addr)
        if inner is not None and not _is_public(inner):
            return False
    return addr.is_global and not (
        addr.is_private or addr.is_loopback or addr.is_link_local
        or addr.is_multicast or addr.is_reserved or addr.is_unspecified)


def _refused_by_name(host: str) -> bool:
    return (host == "localhost" or host.endswith(".localhost")
            or host.endswith(".internal") or "." not in host)


def assert_public_http_url(url: str, *, https_only: bool = True) -> SplitResult:
    """Return the parsed URL, or raise ``ValueError`` saying why it is refused.

    The message never repeats the URL: it names the rule and, for an address
    failure, the offending address — enough for a 422 and for a bounded log line.
    """
    if not isinstance(url, str):             # a discovery document can say anything
        raise ValueError("must be a URL")
    parts = urlsplit(url.strip())
    if parts.scheme != "https" and not (parts.scheme == "http" and not https_only):
        raise ValueError("must be an https URL" if https_only else "must be an http(s) URL")
    if "@" in parts.netloc or parts.username is not None or parts.password is not None:
        raise ValueError("must not contain a username or password")
    try:
        port = parts.port
    except ValueError:
        raise ValueError("has an invalid port") from None
    if port not in (None, 443 if parts.scheme == "https" else 80):
        raise ValueError("must use the default port for its scheme")
    host = (parts.hostname or "").rstrip(".")
    if not host:
        raise ValueError("has no hostname")

    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if not _is_public(literal):
            raise ValueError(f"must not point at a private or internal address ({literal})")
        return parts

    if _refused_by_name(host):
        raise ValueError("must not point at a local or internal hostname")
    try:
        addrs = _resolve(host)
    except (OSError, UnicodeError):          # gaierror, or an IDN label that will not encode
        raise ValueError("hostname does not resolve") from None
    if not addrs:
        raise ValueError("hostname does not resolve")
    for raw in addrs:
        try:
            addr = ipaddress.ip_address(raw.split("%", 1)[0])   # strip a v6 zone id
        except ValueError:
            raise ValueError(f"hostname resolves to an unusable address ({raw})") from None
        if not _is_public(addr):
            raise ValueError(f"hostname resolves to a private or internal address ({addr})")
    return parts
