"""Configuration resolution for the Foxy Audit SDK.

Priority for every setting: explicit kwarg → environment variable → default.
The SDK is a graceful no-op for the HTTP path when no API key is configured
(it still fires the local UDP ping so the desktop fox reacts), so importing
and decorating is always safe even before a key/backend exist.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import os
from dataclasses import dataclass

from . import spool

log = logging.getLogger("foxy_audit")

# The UDP host/port are fixed by the desktop app's sdk_bridge listener.
DEFAULT_ENDPOINT = "http://127.0.0.1:8000"
DEFAULT_UDP_HOST = "127.0.0.1"
DEFAULT_UDP_PORT = 9999
DEFAULT_TIMEOUT = 5.0

# Preflight-guard modes. "observe" is the historical, fully back-compatible path
# (run first, hash after). "block"/"redact" evaluate policy BEFORE the wrapped
# function runs. Anything else resolves back to "observe".
DEFAULT_MODE = "observe"
_VALID_MODES = ("observe", "block", "redact")

# Response scanning (OWASP LLM05). A SEPARATE control from `mode`, deliberately:
# `mode` governs the prompt, and folding the response scan into it would mean
# every service already running mode="block" started raising on RESPONSES the
# moment it upgraded — a new exception in someone else's application, delivered
# by a version bump they read as a feature they did not ask for.
#
# So the default is "observe": always detect, always record the labels, never
# prevent and never rewrite. Nothing the caller receives changes; the evidence
# record just gains honest LLM05 signal. Prevention is "block", and it is opt-in
# because a false positive on the response side raises into the caller's own
# code. "off" disables the scan entirely.
DEFAULT_RESPONSE_SCAN = "observe"
_VALID_RESPONSE_SCAN = ("off", "observe", "block")

# Org policy (P4 §B). ON by default: a workspace that tightens to block should
# reach every deployment without waiting for a redeploy. FOXY_ORG_POLICY=off
# stops the fetch entirely — for air-gapped installs, or teams who want code to
# be the only source of truth. Switching it off can only make enforcement
# weaker-or-equal to what the code already says, so it is not a way around local
# blocking.
DEFAULT_ORG_POLICY_TTL = 300.0        # 5 minutes ≈ 12 requests/hour per process
_FALSEY = {"0", "false", "no", "off"}

# L59 · the Inspector while the program runs (foxy-extras plans/features-2027/f1-inspector.md, 6.7). `off` is the
# default; `deep` watches each audited call. The SRS's `light` is not in this version. A value in code is checked by
# `FoxyClient.__init__`, which raises (A1.2); FOXY_INSPECT is read here, which never raises: `light` or any other
# value logs one line per process and means off.
INSPECT_MODES = ("off", "deep")
_inspect_warned = False


def _inspect_mode(given, env: str | None) -> str:
    global _inspect_warned
    if given is not None:
        value = str(given).strip().lower()
        return value if value in INSPECT_MODES else "off"
    value = (env or "").strip().lower()
    if value in ("",) + INSPECT_MODES:
        return value or "off"
    if not _inspect_warned:
        _inspect_warned = True
        # The variable's name and why, never its value.
        log.warning("foxy-audit: FOXY_INSPECT is %s, so the Inspector is off. It takes off or deep.",
                    "light, which is not in this version" if value == "light" else "not off or deep")
    return "off"


def _inspect_hosts(env: str | None) -> tuple:
    """FOXY_INSPECT_HOSTS: the hosts a program here is declared to call, comma-separated, lower-cased; `*.` names a
    whole domain."""
    return tuple(h.strip().lower().rstrip(".") for h in (env or "").split(",") if h.strip())

# Spool bounds (#327). The numbers, and more importantly the POLICY at the bound,
# live in `spool.py` next to the code that enforces them; these are the levers.
#
# Environment variables rather than FoxyClient keywords, deliberately: they are
# operational limits belonging to whoever runs the process, not a property of
# the code that decorated a function — and the person who needs to raise a cap
# on a machine whose backend has been down for a week is usually not the person
# who can redeploy. `FOXY_SPOOL_MAX_ROWS=0` turns the cap off, which is a
# customer choosing an unbounded spool over a refused write; that is a real
# answer and the config has to be able to express it.
_ENV_SPOOL_MAX_ROWS = "FOXY_SPOOL_MAX_ROWS"
_ENV_SPOOL_RECEIPT_TTL = "FOXY_SPOOL_RECEIPT_TTL"

# 🔴 #413 · PLAIN HTTP TO ANOTHER MACHINE IS REFUSED. Every request to the
# endpoint carries `Authorization: Bearer <api_key>`, and until 1.18.0 nothing
# looked at the scheme: `FOXY_BACKEND_URL=http://staging.internal` put the key
# on the network in cleartext on every upload, silently.
#
# THE RULE: `https://` anywhere; `http://` only to a LOOPBACK host, spelt as
#   * an IPv4 literal in 127.0.0.0/8, or `::1` (also as `::ffff:127.x.x.x`), or
#   * exactly `localhost` (any case).
# Everything else over `http://` — any other name, including one that happens
# to RESOLVE to loopback, `0.0.0.0`, a private address, an empty host — is
# refused unless `FOXY_ALLOW_INSECURE=1`. The host is the one `requests`
# connects to, and a URL whose host Python's parser and `requests`' parser read
# differently is refused outright, opt-out or not (iris-b1b rework 3 · W1; see
# `spool.read_endpoint`).
#
# ⚠ NO DNS LOOKUP, DELIBERATELY. Resolving at config time costs a lookup on
# the import path of the customer's process, can hang on a broken resolver, and
# proves nothing: the name is resolved AGAIN at send time, possibly to
# somewhere else. A name is judged by what it is, not by where it points today;
# anyone whose loopback backend has another name can write 127.0.0.1.
#
# ⚠ TWO DOORS, TWO ANSWERS — THE R3b SPLIT (`client._checked_system_id`), and
# the first version of this fix got it wrong by raising at both:
#
#   * THE CODE DOOR — `FoxyConfig(endpoint=...)`, `resolve(endpoint=...)`,
#     `FoxyClient(endpoint=...)`, `foxy doctor --backend`. The developer typed
#     it and sees the traceback: `InsecureEndpointError` at build time.
#   * THE ENV DOOR — `FOXY_BACKEND_URL`. Deploy configuration, written by
#     someone else and first exercised in production. Raising would make it the
#     only environment variable in the package able to stop a customer's
#     process, over telemetry. So `resolve` logs ONE error naming the variable
#     and builds the config with `endpoint_refused=True`: events still spool,
#     every send path refuses the endpoint (the dispatcher keeps the rows with
#     the refusal as `last_error`; the org-policy fetch skips), `foxy doctor`
#     says so, and nothing leaves the machine. Under `audit_required=True` the
#     undelivered event reaches the caller as the `AuditRequiredError` they
#     asked for, through the machinery that already exists.
#
# And the configured URL is not the only route to the wire: `send_options`
# pins redirects off and, for a loopback endpoint, proxies off, on EVERY
# request that carries the key. Schemes other than http(s) are not this rule's
# business: `requests` refuses them before any header is sent.
_ENV_ALLOW_INSECURE = "FOXY_ALLOW_INSECURE"
_TRUTHY = {"1", "true", "yes"}


_warned_insecure: set = set()

#: #462 · the words that turn FOXY_AUDIT_REQUIRED on. It read `_TRUTHY` on the
#: unstripped value, so `on`, and `true` with a trailing space, left it off
#: without a word. `_TRUTHY` itself stays as it is: FOXY_ALLOW_INSECURE reads
#: it, and an opt-out of a security rule should take only the plainest yes.
_REQUIRED_ON = _TRUTHY | {"on"}
#: Unreadable FOXY_AUDIT_REQUIRED values already reported.
_warned_required: set = set()


def _audit_required_from_env(raw) -> bool:
    """#462 · FOXY_AUDIT_REQUIRED, read. The env door logs and never raises.

    Stripped and case-folded. ``1``, ``true``, ``yes`` and ``on`` turn it on;
    unset, empty, ``0``, ``false``, ``no`` and ``off`` leave it off. Any other
    word also leaves it off, as before, but now says so in the log, once per
    value: a setting someone meant to switch on is the one that must not fail
    in silence.
    """
    if raw is None:
        return False
    value = raw.strip().lower()
    if value in _REQUIRED_ON:
        return True
    if value and value not in _FALSEY and value not in _warned_required:
        _warned_required.add(value)
        log.warning(
            "foxy-audit: FOXY_AUDIT_REQUIRED=%r is not a value the SDK reads, so "
            "audit_required stays off. Use true to turn it on, or false.", raw)
    return False


class InsecureEndpointError(ValueError):
    """The endpoint is plain ``http://`` to a host that is not this machine."""


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    mapped = getattr(ip, "ipv4_mapped", None)
    return ip.is_loopback or bool(mapped and mapped.is_loopback)


def _host(parts) -> str:
    """The host ``requests`` connects to: lower-case, IPv6 brackets off."""
    return (parts.host or "").strip("[]")


def ambiguous_endpoint(url: str) -> bool:
    """🔴 iris-b1b rework 3 · W1 · Python's URL parser and the one ``requests``
    sends with read this URL's destination differently — a backslash in the
    authority is the known case (``spool.read_endpoint``). The SDK cannot say
    where such a URL goes, so every door refuses it, and ``FOXY_ALLOW_INSECURE``
    does not unlock it: the opt-out accepts cleartext to a host the SDK can
    name, and this one it cannot."""
    return spool.read_endpoint(url)[1] == "ambiguous"


def insecure_endpoint(url: str) -> bool:
    """True when ``url`` may not carry the API key: plain http to a host that is
    not this machine — judged on the host ``requests`` connects to — or a URL
    whose host the two parsers read differently (rework 3 · W1).

    A URL too malformed to parse is judged by its scheme alone: ``http:`` with
    no host this code can read is not a host it can call loopback. (The read
    never raises: ``urlsplit`` raises a bare ValueError on ``http://[::1``, and
    unhandled that once made config build raise an UNTYPED error that walked
    past the CLI's ``except InsecureEndpointError``.)"""
    parts, problem = spool.read_endpoint(url)
    if problem == "ambiguous":
        return True
    if parts is None:
        return str(url).strip().lower().startswith("http:")
    if parts.scheme != "http":
        return False
    return not _is_loopback(_host(parts))


def key_may_go(url: str, allow_insecure: bool) -> bool:
    """#425 item 10 · THE RULE, ONCE: may a request carrying the API key go to
    ``url``? Yes unless it is :func:`insecure_endpoint`; then only when the
    opt-out is on and the two parsers agree where it goes (rework 3 · W1).
    ``__post_init__``, ``resolve``, ``transport_ok`` and the send-time backstop
    in ``dispatch`` each wrote it out."""
    return not insecure_endpoint(url) or (allow_insecure and not ambiguous_endpoint(url))


def send_options(url: str) -> dict:
    """``requests`` keyword arguments for EVERY request that carries the key.

    #413 · the scheme rule judges the configured URL, and two defaults could
    move the bearer header somewhere that URL is not:

      * REDIRECTS. ``requests`` follows them by default, so an https endpoint
        answering 3xx toward ``http://`` re-sent the request, and the header,
        in cleartext. Nothing here expects a redirect; a 3xx is now a failed
        delivery, retried and kept like any other.
      * PROXIES. ``HTTP_PROXY`` applies to ``http://`` URLs, so the loopback
        carve-out — the one plain-http case allowed without an opt-out —
        handed the key, in cleartext, to whatever machine the proxy is on. A
        loopback destination never needs a proxy, so for one the environment's
        proxies are switched off. An https endpoint keeps them: a proxy only
        tunnels TLS it cannot read.

    ⚠ iris-b1b B1 · "the environment's proxies" means ALL of them. ``requests``
    reads ``ALL_PROXY`` / ``all_proxy`` as the key ``"all"``; switching off only
    ``"http"`` and ``"https"`` left it standing, ``select_proxy`` picked it, and
    the loopback request went to the proxy with the bearer attached (measured
    at ``d094286``).

    ⚠ iris-b1b rework G6 · AND NO LIST OF KEYS CAN NAME THEM ALL. ``urllib``
    turns any ``<name>_proxy`` variable into the key ``<name>``, so
    ``http://127.0.0.1_proxy`` becomes ``http://127.0.0.1`` — and
    ``select_proxy`` looks up ``scheme://host`` and ``all://host`` BEFORE
    ``http`` and ``all`` (reproduced at ``bd965dd``: the proxy got the request).
    So a loopback endpoint also passes ``no_proxy`` naming its own host:
    ``requests.Session.merge_environment_settings`` hands it to
    ``get_environ_proxies``, whose ``should_bypass_proxies`` then returns true
    and the environment's proxies — every key, and on Windows the registry's —
    are never merged at all. The ``None`` keys stay as a second layer.
    ``test_every_requests_call_in_the_sdk_passes_the_send_options`` is the
    tree-scanning guard that every request carrying the key comes through here.
    """
    options = {"allow_redirects": False}
    parts, _problem = spool.read_endpoint(url)
    if (parts is not None and parts.scheme == "http"
            and _is_loopback(_host(parts))):
        options["proxies"] = {"http": None, "https": None, "all": None,
                              "no_proxy": _host(parts)}
    return options


class EndpointRedirected(RuntimeError):
    """The endpoint answered 3xx. Delivery does not follow it; see below."""


class NotAcknowledged(RuntimeError):
    """#414 · a 2xx that is not the Foxy backend's acknowledgement of the batch. The rows stay spooled."""


def acknowledged_ids(reply) -> set[str] | None:
    """#414 · the event ids a reply acknowledges, or None when it is not the backend's acknowledgement at all.

    The Foxy backend answers ``POST /v1/logs/batch`` with 202 and ``{"status": "pending", "count": n,
    "receipts": [...]}``: one receipt per event, carrying its ``event_id`` and ``"accepted"``, or ``"duplicate"``
    when that event_id was already in the ledger (``routers/logs.py``, ``ingest_batch``; production's frozen
    backend answers the same shape). Until #414 the SDK deleted the batch and wrote an "accepted" receipt for ANY
    2xx: a TLS-inspecting proxy's warning page, a captive portal, an API gateway's ``204``. Evidence destroyed,
    and a record claiming the opposite.

    So a reply counts only for the events its receipts name. Anything else (no JSON, JSON that is not an object,
    an object with no receipt list) is no acknowledgement, and the rows are kept and sent again. Sending again is
    safe: the backend answers a known ``event_id`` with the original row's receipt, ``"duplicate"``.
    """
    if not isinstance(reply, dict):
        return None
    receipts = reply.get("receipts")
    if not isinstance(receipts, list):
        return None
    return {str(r["event_id"]) for r in receipts
            if isinstance(r, dict) and r.get("event_id") and r.get("status") in ("accepted", "duplicate")}


def not_acknowledged(status: int, content_type: str | None, named: int, sent: int) -> str:
    """#414 · what a 2xx that is not an acknowledgement means, for ``last_error`` and ``foxy doctor``."""
    kind = (content_type or "no content type").split(";")[0].strip() or "no content type"
    if named:
        return (f"the backend's acknowledgement named {named} of the {sent} event(s) sent; the others are kept "
                f"and sent again.")
    return (f"the endpoint answered HTTP {status} ({kind}), but not with the Foxy backend's acknowledgement, so "
            f"nothing counts as delivered: the {sent} event(s) are kept and sent again. A proxy, a captive portal "
            f"or a gateway in front of the backend answers this way.")


def redirect_refusal(status: int, location: str | None) -> str:
    """What a 3xx from the endpoint means, for ``last_error`` and ``foxy doctor``.

    🔴 #413 gate · with redirects off, a 3xx is a RESPONSE, not a hop — and it
    is not a delivery. ``raise_for_status`` raises only at 400 and up, so a 3xx
    walked past it, its HTML body failed ``json()``, the fallback meant for a
    202 with a non-JSON body recorded ``"accepted"``, and ``spool.ack`` DELETED
    the batch and wrote a receipt saying it was delivered. Evidence destroyed,
    and a record claiming the opposite. A 3xx is now a failed delivery: kept,
    retried, and this sentence in ``last_error``.

    The target is shown as scheme, host and path only — no query, no userinfo
    — because a Location header can carry a token.

    iris-b1c item 12 · THREE HONEST ANSWERS, NOT ONE. "no Location header" was
    said for a header that was there but unreadable or ambiguous, and a 1xx was
    called a redirect. Missing, unreadable (of an ambiguous one nothing is
    shown: which part is the host is what is in doubt), and not a redirect."""
    if status < 300:
        return (
            f"the endpoint answered HTTP {status}, an interim response: not a success "
            f"and not a redirect, so nothing was delivered; the events are kept and "
            f"retried. A server or proxy that answers ingest with a bare 1xx is "
            f"misconfigured.")
    if not location:
        target = "no Location header"
    else:
        parts, problem = spool.read_endpoint(location)
        if parts is not None and (parts.host or parts.path):
            host = f"{parts.scheme or ''}://{parts.host}" if parts.host else ""
            target = f"Location {host}{parts.path or ''}"
        elif problem == "ambiguous":
            target = "a Location header whose target could not be read unambiguously"
        else:
            target = "a Location header that could not be read"
    return (
        f"the endpoint answered HTTP {status} ({target}), a redirect. The SDK "
        f"does not follow redirects (one can carry the API key somewhere the "
        f"endpoint rule never judged), so nothing was delivered; the events are "
        f"kept and retried. The endpoint is probably misconfigured: set it to "
        f"the URL the redirect points at (a trailing-slash difference is the "
        f"usual cause).")


def _refusal(url: str, source: str = "") -> str:
    parts, problem = spool.read_endpoint(url)
    if problem == "ambiguous":
        # rework 3 · W1 · nothing of the URL is shown: which part is the host
        # is exactly what is in doubt, and one of the readings has userinfo.
        return (
            f"foxy-audit: refusing the endpoint{source}: Python's URL parser "
            f"and the one `requests` sends with read its host differently (a "
            f"backslash in the address does this), so there is no telling which "
            f"machine your API key would go to. Write it plainly, as "
            f"scheme://host[:port]/path; {_ENV_ALLOW_INSECURE} does not change "
            f"this.")
    # The HOST, not the URL: a URL can carry `user:password@`, and a message
    # about leaking a credential must not print one.
    if parts is None:
        shown = "a malformed http:// URL"
    else:
        shown = f"http://{parts.host or ''}{f':{parts.port}' if parts.port else ''}"
    return (
        f"foxy-audit: refusing the endpoint {shown}{source}: it is plain http to a "
        f"host that is not this machine, so your API key would cross the "
        f"network in cleartext in every request's Authorization header. Use "
        f"https://, or 127.0.0.1 / ::1 / localhost for a backend on this "
        f"machine. If you "
        f"deliberately accept cleartext on a network you control, set "
        f"{_ENV_ALLOW_INSECURE}=1.")


def _bounded(raw, fallback: float) -> float:
    """Parse a spool bound, falling back rather than raising.

    `FoxyConfig.resolve` is a pure resolver the module docstring promises can
    always be run, so a typo in a deploy variable must not stop a customer's
    process over telemetry. A negative value is meaningless for both bounds and
    reads as the default rather than as "off" — "off" has an exact spelling, 0.

    ⚠ `float()` ACCEPTS "inf" AND "nan", AND A RANGE CHECK DOES NOT CATCH
    EITHER. `nan < 0` is False and `nan == 0` is False, so a nan walked
    straight past both guards below; `inf` passed them honestly. What each
    then did is the opposite of a fallback:

      * `FOXY_SPOOL_MAX_ROWS=inf` reached `int(inf)` in `resolve` and raised
        OverflowError — `=nan` raised ValueError — so `FoxyConfig.resolve` and
        every `FoxyClient(...)` in the process DIED over a telemetry variable
        this function's own docstring promises will fall back. `1e400` is the
        same value by a spelling nobody would flag in review.
      * `FOXY_SPOOL_RECEIPT_TTL=nan` resolved quietly to nan, and then EVERY
        comparison against it is False — so `ack` prunes nothing and receipt
        growth, the one unbounded thing on the fully healthy path, is silently
        back. Silently is the word that matters: `inf` at least reads as
        "never" to whoever typed it.

    So the bound has to be a real number, not merely a non-negative one.
    """
    if raw is None:
        return fallback
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return fallback
    if not math.isfinite(value):
        return fallback
    if value < 0:
        return fallback
    return value


def _row_cap(raw) -> int:
    """A spool row cap, as a whole number of rows. NEVER ROUNDED TO ZERO.

    ⚠ THIS WAS `int(_bounded(...))`, AND ON ONE CLASS OF INPUT IT PRODUCED THE
    EXACT OPPOSITE OF WHAT WAS ASKED. `FOXY_SPOOL_MAX_ROWS=0.5` is a positive,
    finite, perfectly legal value that `_bounded` returns unchanged — and
    `int()` truncates it to 0, which `EventSpool` reads as the cap being
    **OFF**. A variable set to bound the spool as tightly as possible switched
    the bound off entirely, silently, and the file it was meant to cap grew
    without limit. Same for `1e-3`, and for anything else under one row.

    THE RULE IS THAT ROUNDING MUST NEVER WEAKEN THE BOUND, which is what picks
    this over falling back to the default and over `ceil`:

      * **A fractional cap is still a request for a cap.** The default is
        100_000 rows; for a customer who typed 0.5 that is no more what they
        asked for than 0 was, and it is the same failure in politer clothing —
        the spool is effectively unbounded either way. One row is the smallest
        cap a row count can express, so it is what "as tight as possible"
        rounds to. It is also the only point where rounding is forced to
        loosen, because there is nothing tighter to round to.
      * **Everything at or above one row is left exactly as it was.** `ceil`
        would move 2.4 to 3 — a LOOSER cap than the one asked for, on an input
        that was never broken. Truncation there is already the conservative
        direction, and this fix touches only the values that inverted.
      * **It stays monotone.** With a fallback, tuning 2 → 1 → 0.5 would jump
        the cap 2 → 1 → 100_000: a discontinuity in the middle of the range
        that nothing about the variable's name would predict.

    ZERO IS UNTOUCHED, because it is not a rounding artefact: 0 is the exact
    spelling of "off" for the customer who would rather have an unbounded spool
    than a refused write, and the two answers have to stay expressible.

    ⚠ AND NONE OF THIS APPLIES TO `FOXY_SPOOL_RECEIPT_TTL`, which is a
    duration, not a count. Half a second is a real (if aggressive) TTL and is
    honoured as typed; there is no `int()` on that path and none belongs there.
    """
    rows = _bounded(raw, spool.DEFAULT_MAX_ROWS)
    if rows == 0:
        return 0                          # "off" — the exact spelling, kept
    return max(1, int(rows))


#: L86 (foxy-extras plans/features-2027/f8-smart-test-attacks.md, 5.2 A5; the Step 0 report's S4) · None, or the
#: list `foxy attack` reads its notes from while it runs. `foxy attack` sets it BEFORE it imports the app it attacks
#: and sets it back to None when it ends. While it is a list, `FoxyConfig.enabled` is False for every client, a key
#: in code and a key in the environment alike, so no client resumes the spool, registers the workspace's policy for
#: a fetch, or sends anything: no attack becomes a record (D3). Not a setting and not in the environment, so nothing
#: a deployment sets can turn it on, and a normal process never sees it as anything but None.
_ATTACK_RUN: list | None = None


@dataclass(frozen=True)
class FoxyConfig:
    api_key: str = ""
    endpoint: str = DEFAULT_ENDPOINT
    udp_host: str = DEFAULT_UDP_HOST
    udp_port: int = DEFAULT_UDP_PORT
    desktop_ping: bool = True
    timeout: float = DEFAULT_TIMEOUT
    # #460 · the key named by `commitment_key=` or FOXY_COMMITMENT_KEY, else "". It no longer falls back to the API
    # key here: a sending FoxyClient fills it from the key file (`commitment_key_path`, else beside the spool), and
    # uses the API key only when that file can be neither read nor made, and says so.
    commitment_key: str = ""
    # #460 · where the commitment key file is, when `commitment_key=` / FOXY_COMMITMENT_KEY name no key: the
    # `commitment_key_path=` kwarg, else FOXY_COMMITMENT_KEY_FILE, else "" (beside the spool,
    # `sidecar.default_key_path`).
    commitment_key_path: str = ""
    # Path to the customer-owned salt sidecar. Empty (the default) = commitments
    # are unsalted, byte-identical to every row already written. Setting it turns
    # per-event salting ON, because a salt with nowhere to live is a commitment
    # nobody can ever prove — the storage IS the feature switch.
    salt_sidecar_path: str = ""
    spool_path: str = ""
    client_id: str = ""
    # The declared AI system this process's events are attributed to (R3), as
    # `GET /v1/systems` spells it. Empty (the default) = no attribution, and
    # that is a first-class state rather than a weaker one: an event with no
    # `system_id` is the event this SDK has always sent, byte for byte.
    #
    # ⚠ RESOLVED HERE, VALIDATED IN `FoxyClient.__init__`. This classmethod is a
    # pure resolver that must never raise — the module docstring promises that
    # importing and decorating is always safe — while a malformed id has to be
    # LOUD, because it is deterministic: it costs every event in the process its
    # attribution, for the life of the process, and nothing downstream can tell
    # that apart from a system that simply produced no traffic. Splitting the
    # two keeps both properties; `client._checked_system_id` says why loud
    # rather than the quiet fallback `mode` and `response_scan` take.
    system_id: str = ""
    audit_required: bool = False
    mode: str = DEFAULT_MODE
    # Whether `mode` was CHOSEN or is just the default. Load-bearing for P4 §B:
    # an org may fill in a mode where the code specified none, but must not
    # override a mode the code stated explicitly. Collapsing the two — which is
    # what `mode` alone does, since it always resolves to a concrete string —
    # would silently hand the org override rights it must not have.
    mode_is_explicit: bool = False
    # "off" | "observe" | "block" — see DEFAULT_RESPONSE_SCAN above. Orthogonal
    # to `mode`: observe the prompt and block the response is a valid pairing.
    response_scan: str = DEFAULT_RESPONSE_SCAN
    org_policy_enabled: bool = True
    org_policy_ttl: float = DEFAULT_ORG_POLICY_TTL
    # Undelivered events this spool file will hold PER `(endpoint, api_key)`
    # PAIR (1.18.0, #412) before REFUSING new ones; 0
    # disables the cap. At the cap nothing already spooled is discarded — see
    # `spool.SpoolFull` for why refusing beats evicting on an evidence product.
    spool_max_rows: int = spool.DEFAULT_MAX_ROWS
    # How long a delivery receipt is kept. Receipts are acknowledgements, not
    # evidence, and are the one table that grew forever on the healthy path.
    spool_receipt_ttl: float = spool.DEFAULT_RECEIPT_TTL_SECONDS
    # The local statistical injection classifier (`injection.classifier`,
    # ruleset 2026.09.2). ON by default — the owner's decision, 2026-09-22 —
    # and a customer turns it off with `FoxyClient(injection_classifier=False)`
    # or `FOXY_INJECTION_CLASSIFIER=off`. Off can only make enforcement
    # weaker-or-equal; the six regex rules run regardless. The frozen ruleset
    # records the switch beside the classifier, so a row's evidence says the
    # boundary exists, and `explain` can tell from the row alone when it was off.
    injection_classifier: bool = True
    # #413 · the deliberate opt-out from the plain-http refusal. `resolve`
    # reads it from FOXY_ALLOW_INSECURE; a directly built FoxyConfig passes it.
    allow_insecure: bool = False
    # #413 · the ENV door's answer: the endpoint came from FOXY_BACKEND_URL, is
    # plain http off this machine, and was not opted in. The config builds —
    # the host keeps running — and every send path refuses it. See above.
    endpoint_refused: bool = False
    # L59 · `off` or `deep` (`FoxyClient(inspect=)`, else FOXY_INSPECT), and the hosts FOXY_INSPECT_HOSTS declares.
    inspect: str = "off"
    inspect_hosts: tuple = ()
    # L86 rework 1 (F8 Amendment 3, R1) · stamped True by `FoxyClient` when it is built while `foxy attack` runs, so
    # that client is never `enabled` and records nothing for its whole life, after the run too. Never set by `resolve`
    # and never from the environment.
    attack_run: bool = False

    def __post_init__(self) -> None:
        if not insecure_endpoint(self.endpoint):
            return
        if self.endpoint_refused:
            return
        # rework 3 · W1 · the opt-out is for cleartext to a host the SDK can
        # name; a URL the parsers disagree on names none.
        if not key_may_go(self.endpoint, self.allow_insecure):
            raise InsecureEndpointError(_refusal(self.endpoint))
        host = getattr(spool.read_endpoint(self.endpoint)[0], "host", None)
        if host not in _warned_insecure:          # once per host per process
            _warned_insecure.add(host)
            log.warning(
                "foxy-audit: %s is set, so the API key is being sent over "
                "plain http to %s, readable by anything on the network path.",
                _ENV_ALLOW_INSECURE, host)

    @classmethod
    def resolve(
        cls,
        api_key: str | None = None,
        endpoint: str | None = None,
        udp_host: str | None = None,
        udp_port: int | None = None,
        desktop_ping: bool = True,
        timeout: float = DEFAULT_TIMEOUT,
        commitment_key: str | None = None,
        commitment_key_path: str | None = None,
        salt_sidecar_path: str | None = None,
        spool_path: str | None = None,
        client_id: str | None = None,
        system_id: str | None = None,
        audit_required: bool | None = None,
        mode: str | None = None,
        response_scan: str | None = None,
        org_policy: bool | None = None,
        org_policy_ttl: float | None = None,
        spool_max_rows: int | None = None,
        spool_receipt_ttl: float | None = None,
        injection_classifier: bool | None = None,
        inspect: str | None = None,
    ) -> "FoxyConfig":
        key = api_key if api_key is not None else os.getenv("FOXY_API_KEY", "")
        ep = endpoint if endpoint is not None else os.getenv("FOXY_BACKEND_URL", DEFAULT_ENDPOINT)
        allow = os.getenv(_ENV_ALLOW_INSECURE, "").strip().lower() in _TRUTHY
        # #413 · THE ENV DOOR LOGS; THE CODE DOOR (a kwarg) RAISES in
        # __post_init__. See the block above `InsecureEndpointError`. A URL the
        # parsers disagree on is refused even under the opt-out (rework 3 · W1).
        refused = endpoint is None and not key_may_go(ep, allow)
        if refused:
            host = getattr(spool.read_endpoint(ep)[0], "host", None)
            if ("refused", host) not in _warned_insecure:
                _warned_insecure.add(("refused", host))
                log.error(
                    "%s Nothing is being sent there: events are still recorded "
                    "in the local spool and held, and `foxy doctor` reports "
                    "them, until the variable is fixed.",
                    _refusal(ep, " (from FOXY_BACKEND_URL)"))
        env_mode = os.getenv("FOXY_MODE")
        raw_mode = mode if mode is not None else (env_mode if env_mode is not None else DEFAULT_MODE)
        resolved_mode = str(raw_mode).strip().lower()
        # "Explicit" means a human said so — a kwarg or FOXY_MODE. An invalid
        # value still counts: they meant to choose something, and falling back to
        # observe should not hand the org override rights they did not intend.
        explicit = mode is not None or env_mode is not None
        if resolved_mode not in _VALID_MODES:
            resolved_mode = DEFAULT_MODE
        raw_scan = (response_scan if response_scan is not None
                    else os.getenv("FOXY_RESPONSE_SCAN", DEFAULT_RESPONSE_SCAN))
        resolved_scan = str(raw_scan).strip().lower()
        if resolved_scan not in _VALID_RESPONSE_SCAN:
            # An unreadable value must not silently become "block" — falling back
            # to the default keeps a typo from raising in someone's production.
            resolved_scan = DEFAULT_RESPONSE_SCAN
        env_org = os.getenv("FOXY_ORG_POLICY")
        org_on = (org_policy if org_policy is not None
                  else (env_org.strip().lower() not in _FALSEY if env_org is not None else True))
        env_classifier = os.getenv("FOXY_INJECTION_CLASSIFIER")
        classifier_on = (injection_classifier if injection_classifier is not None
                         else (env_classifier.strip().lower() not in _FALSEY
                               if env_classifier is not None else True))
        raw_ttl = (org_policy_ttl if org_policy_ttl is not None
                   else os.getenv("FOXY_ORG_POLICY_TTL"))
        try:
            ttl = float(raw_ttl) if raw_ttl is not None else DEFAULT_ORG_POLICY_TTL
        except (TypeError, ValueError):
            ttl = DEFAULT_ORG_POLICY_TTL
        if ttl <= 0:
            ttl = DEFAULT_ORG_POLICY_TTL
        # ⚠ ONLY A STRING IS STRIPPED, and this classmethod is why. A non-string
        # `system_id=` would raise AttributeError HERE, out of a pure resolver
        # the module docstring promises can always be run — and it would raise
        # the wrong exception type from the wrong place, several frames above
        # the door that is supposed to answer for it. Passed through instead,
        # so `client._checked_system_id` refuses it by name.
        raw_system_id = (system_id if system_id is not None
                         else os.getenv("FOXY_SYSTEM_ID", ""))
        if isinstance(raw_system_id, str):
            raw_system_id = raw_system_id.strip()
        # #461 · stripped the same way, and checked in FoxyClient by the same two
        # doors: the ledger refuses a client_id outside its charset.
        raw_client_id = client_id or os.getenv("FOXY_CLIENT_ID", "")
        if isinstance(raw_client_id, str):
            raw_client_id = raw_client_id.strip()
        return cls(
            api_key=key.strip(),
            endpoint=ep.rstrip("/"),
            udp_host=udp_host or DEFAULT_UDP_HOST,
            udp_port=int(udp_port or DEFAULT_UDP_PORT),
            desktop_ping=desktop_ping,
            timeout=timeout,
            commitment_key=(commitment_key if commitment_key is not None
                            else os.getenv("FOXY_COMMITMENT_KEY", "")).strip(),
            commitment_key_path=(commitment_key_path
                                 or os.getenv("FOXY_COMMITMENT_KEY_FILE", "")).strip(),
            salt_sidecar_path=(salt_sidecar_path
                               or os.getenv("FOXY_SALT_SIDECAR", "")).strip(),
            spool_path=spool_path or os.getenv("FOXY_SPOOL_PATH", ""),
            # FoxyClient persists a generated identity in the local spool when
            # no explicit identity is supplied. Empty here is intentional.
            client_id=raw_client_id,
            # Stripped of surrounding whitespace and otherwise UNTOUCHED: not
            # lower-cased, not un-braced, not re-dashed. The ledger accepts
            # exactly one spelling and the caller already has it — it is what
            # `GET /v1/systems` returned them — so repairing a near-miss here
            # would send an id nobody typed, which is the objection `_typed_tag`
            # makes to trimming a policy tag, and it would swallow the typo the
            # validation in FoxyClient exists to surface.
            system_id=raw_system_id,
            audit_required=(audit_required if audit_required is not None
                            else _audit_required_from_env(os.getenv("FOXY_AUDIT_REQUIRED"))),
            mode=resolved_mode,
            mode_is_explicit=explicit,
            response_scan=resolved_scan,
            org_policy_enabled=bool(org_on),
            org_policy_ttl=ttl,
            spool_max_rows=_row_cap(
                spool_max_rows if spool_max_rows is not None
                else os.getenv(_ENV_SPOOL_MAX_ROWS)),
            spool_receipt_ttl=_bounded(
                spool_receipt_ttl if spool_receipt_ttl is not None
                else os.getenv(_ENV_SPOOL_RECEIPT_TTL),
                spool.DEFAULT_RECEIPT_TTL_SECONDS),
            injection_classifier=bool(classifier_on),
            allow_insecure=allow,
            endpoint_refused=refused,
            inspect=_inspect_mode(inspect, os.getenv("FOXY_INSPECT")),
            inspect_hosts=_inspect_hosts(os.getenv("FOXY_INSPECT_HOSTS")),
        )

    @property
    def enabled(self) -> bool:
        """True when the SDK should stream to the cloud backend.

        When False, the decorator still runs the wrapped function and still
        fires the local desktop ping — it just skips the HTTP POST.

        L86 · False for every client while `foxy attack` runs (:data:`_ATTACK_RUN`), and for its whole life for one
        built during a run (``attack_run``, rework 1, R1).
        """
        return bool(self.api_key) and not self.attack_run and _ATTACK_RUN is None

    @property
    def transport_ok(self) -> bool:
        """May a request carrying the API key go to ``endpoint``? #413. Never to
        one the two URL parsers read differently, opt-out or not (rework 3 · W1)."""
        return key_may_go(self.endpoint, self.allow_insecure)
