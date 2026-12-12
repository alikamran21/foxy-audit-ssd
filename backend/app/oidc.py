"""Minimal OIDC authorization-code helpers for enterprise SSO (P3 · §H).

Uses the confidential-client code flow: the id_token is fetched server-to-server
from the IdP token endpoint over TLS with client authentication, so per OIDC Core
§3.1.3.7 its signature need not be re-verified here — we still validate iss, aud,
exp, and nonce. Keeps SSO dependency-free (urllib + stdlib), inert until an org
configures a connection.
"""

from __future__ import annotations

import base64
import json
import logging
import time
from urllib import parse as urlparse
from urllib import request as urlrequest

from .urlsafety import assert_public_http_url

log = logging.getLogger("foxy.oidc")

_DISCOVERY_CACHE: dict[str, dict] = {}


class _NoRedirect(urlrequest.HTTPRedirectHandler):
    """Refuse every redirect. ``urlopen`` follows 3xx by default, and a public
    issuer answering ``302 Location: http://169.254.169.254/`` is the classic
    way past a destination check (#367). Returning ``None`` makes the default
    handler raise ``HTTPError``, which both callers already catch."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D102
        return None


_OPENER = urlrequest.build_opener(_NoRedirect())


def _token_endpoint(doc: dict, issuer: str) -> str:
    """The token endpoint the discovery document names, checked before we
    connect to it.

    The document is remote input: an issuer that passed the write-time check
    can still name ``https://10.0.0.5/token`` here, and ``exchange_code`` POSTs
    the client secret to whatever it says. Same check as the issuer, at the
    moment of use. ``authorization_endpoint`` is NOT checked: the server never
    connects to it — it goes into the browser redirect (routers/sso.py,
    ``discover_sso``) — so a check there buys no SSRF protection and would
    502 an IdP whose login host is on a non-443 port or unresolvable from
    Foxy's VM. Only what this process fetches is this process's to judge.
    """
    endpoint = doc.get("token_endpoint") or (issuer.rstrip("/") + "/token")
    assert_public_http_url(endpoint, https_only=True)
    return endpoint


def discover(issuer: str) -> dict:
    """Fetch (and cache) the IdP's OpenID configuration document."""
    issuer = issuer.rstrip("/")
    if issuer in _DISCOVERY_CACHE:
        return _DISCOVERY_CACHE[issuer]
    url = issuer + "/.well-known/openid-configuration"
    # Checked here, not only in routers/sso.py: DNS can change between the save
    # and this fetch, and the fetch is the part that matters (#367).
    assert_public_http_url(url, https_only=True)
    with _OPENER.open(url, timeout=8) as resp:            # noqa: S310 — checked above
        doc = json.loads(resp.read().decode("utf-8"))
    _DISCOVERY_CACHE[issuer] = doc
    return doc


def build_authorize_url(*, issuer: str, client_id: str, redirect_uri: str,
                        state: str, nonce: str) -> str:
    endpoint = discover(issuer).get("authorization_endpoint") or (issuer.rstrip("/") + "/authorize")
    query = urlparse.urlencode({
        "response_type": "code", "client_id": client_id, "redirect_uri": redirect_uri,
        "scope": "openid email profile", "state": state, "nonce": nonce,
    })
    return f"{endpoint}?{query}"


def exchange_code(*, issuer: str, client_id: str, client_secret: str,
                  code: str, redirect_uri: str) -> dict:
    """Exchange an auth code for tokens at the IdP token endpoint (server-to-server)."""
    endpoint = _token_endpoint(discover(issuer), issuer)
    data = urlparse.urlencode({
        "grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri,
        "client_id": client_id, "client_secret": client_secret,
    }).encode("utf-8")
    req = urlrequest.Request(endpoint, data=data, method="POST",
                             headers={"Content-Type": "application/x-www-form-urlencoded",
                                      "Accept": "application/json"})
    with _OPENER.open(req, timeout=10) as resp:           # noqa: S310 — checked by _token_endpoint
        return json.loads(resp.read().decode("utf-8"))


def decode_id_token(id_token: str) -> dict:
    """Decode the id_token payload (no signature check — code flow is TLS-trusted)."""
    payload_b64 = id_token.split(".")[1]
    payload_b64 += "=" * (-len(payload_b64) % 4)
    return json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8"))


def valid_claims(claims: dict, *, issuer: str, client_id: str, nonce: str) -> bool:
    """Validate the standard security claims for our flow."""
    aud = claims.get("aud")
    aud_ok = client_id == aud or (isinstance(aud, list) and client_id in aud)
    iss_ok = (claims.get("iss") or "").rstrip("/") == issuer.rstrip("/")
    exp_ok = int(claims.get("exp", 0)) > int(time.time()) - 60
    nonce_ok = claims.get("nonce") == nonce
    if not (aud_ok and iss_ok and exp_ok and nonce_ok):
        log.warning("oidc claim check failed (iss=%s aud=%s exp=%s nonce=%s)",
                    iss_ok, aud_ok, exp_ok, nonce_ok)
    return bool(aud_ok and iss_ok and exp_ok and nonce_ok)


def email_verified(claims: dict) -> bool:
    """#580 · did the identity provider verify the address? The ONE rule for both doors that read such claims (company
    SSO and Google sign-in): the JSON `true` (OIDC Core 5.1) or the string "true", which some providers send, and
    nothing else. Not `1`: Google's `not in (True, "true")` let it through, because `1 == True` in Python."""
    value = claims.get("email_verified")
    return value is True or value == "true"
