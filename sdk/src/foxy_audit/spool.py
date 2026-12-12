"""Small durable SQLite spool for metadata-only audit events.

The spool deliberately stores commitments and operational metadata, never the
prompt or response. SQLite WAL makes the hand-off durable before the caller's
process continues; delivery can therefore resume after a crash or outage.
"""

from __future__ import annotations

import functools
import json
import hashlib
import logging
import os
import random
import re
import sqlite3
import sys
import threading
import time
import urllib.parse
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from urllib3.exceptions import LocationParseError
from urllib3.util import parse_url

log = logging.getLogger("foxy_audit")

RETRY_CAP_SECONDS = 300.0
_MAX_DOUBLINGS = 8

#: How many UNDELIVERED events one spool file will hold before it refuses new
#: ones. The spool had no row cap, no byte cap and no TTL, so a customer whose
#: backend was unreachable for a month grew a file without limit on their own
#: disk, and nothing anywhere said so (#327).
#:
#: 🔴 THE NUMBER IS THE CHEAP HALF. THE POLICY AT THE BOUND IS THE DECISION, and
#: on an evidence product it is not close: at the cap the spool REFUSES the new
#: write and raises :class:`SpoolFull`. It does NOT drop the oldest row.
#:
#: An evicted row is evidence that will never be delivered, and the eviction is
#: itself unrecorded — the customer ends up with a chain missing events nobody
#: can name, which is precisely what this product exists to make impossible. A
#: refusal is loud, is counted, shows up in ``foxy doctor``, and under
#: ``audit_required=True`` reaches the caller as an ``AuditRequiredError`` about
#: an event that genuinely was not stored. Refusing is recoverable; eviction is
#: not.
#:
#: ⚠ AND THE REFUSAL IS THE HONEST ANSWER RATHER THAN THE COMFORTABLE ONE. It
#: means a full spool stops recording new events, which sounds worse than
#: dropping one old row and is not: under the default ``audit_required=False``
#: the host application is untouched either way (``log_interaction`` swallows
#: it), so the only difference is WHICH events go missing and whether anyone can
#: tell. Refusing loses the newest, says so, and keeps everything already
#: committed; eviction loses the oldest and says nothing.
#:
#: 100,000 rows of metadata-only payload — the wire body is commitments, counts
#: and bounded labels, on the order of a kilobyte serialised — is roughly 100 MB.
#: Large enough that no healthy deployment reaches it (at the 300 s retry cap a
#: fully offline backend takes weeks of steady traffic to get there), small
#: enough that a customer's disk is not the thing that fails first.
DEFAULT_MAX_ROWS = 100_000

#: How long a delivery RECEIPT is kept. Seven days.
#:
#: Receipts are acknowledgements, not evidence: a row in ``spool_receipts`` says
#: the ledger already has the event, and the ledger is the record. Nothing reads
#: one after the ``submit(wait=True)`` that was waiting for it has returned. The
#: table was written on every ack and deleted by NOTHING, on the fully healthy
#: path — so it is the part of the spool that grows forever when everything is
#: working, which is the only unbounded growth a well-behaved customer would
#: ever have seen.
#:
#: Seven days rather than seven minutes because a receipt is also the local
#: answer to "did this event land", and someone reconciling a week of evidence
#: should still find it. Pruning these is safe in a way pruning ``spool_events``
#: is not, and the two are deliberately governed by different rules.
DEFAULT_RECEIPT_TTL_SECONDS = 7 * 24 * 3600.0


#: How long a batch handed to one flusher is reserved for it. See :meth:`due`.
#:
#: Longer than ``_post``'s ten-second timeout plus the refusal and ladder
#: retries a single batch can trigger, so a flusher doing its job never has a
#: reservation lapse underneath it. Short enough that a process killed
#: mid-delivery returns its rows within half a minute rather than leaving them
#: parked — which is the reason this is a lease at all, rather than a lock
#: somebody would have to clean up after a crash.
DEFAULT_LEASE_SECONDS = 30.0

#: iris-b1b rework G3 · A LEGACY ROW NOT YET FINGERPRINTED: written by 1.17.0 or
#: older, its key still in plaintext and no ``key_ref`` yet. ONE definition,
#: read by ``stats()["unmigrated"]``, the per-open migration and
#: :meth:`EventSpool.fingerprint_all` — three hand-written copies were one drift
#: away from a loop that stops early (B3's moving count) or never stops.
_UNFINGERPRINTED = "api_key != '' AND key_ref = ''"

#: #425 item 18 · one compaction is owed per bump: the statement three writers
#: ran word for word (the key_ref upgrade, the migration's blanking, `rekey`).
_BUMP_SCRUB_GENERATION = (
    "INSERT INTO spool_meta(name, value) VALUES ('scrub_generation', '1') "
    "ON CONFLICT(name) DO UPDATE SET "
    "value = CAST(CAST(value AS INTEGER) + 1 AS TEXT)")


#: L56 (1.21.0) · the egress check's stop count for one client id waits in ``spool_meta`` under this prefix until
#: that client's next record is written (foxy-extras f5-live-proof.md, Amendment 6, A4): durable, so a process that
#: stops a record and exits reports it with the next run's first record.
EGRESS_STOPPED_PREFIX = "egress_stopped:"
#: The ledger's bound on ``egress_stopped`` (``LogIngest``): a count past it is reported as the bound.
EGRESS_STOPPED_MAX = 2 ** 31 - 1
_ADD_EGRESS_STOP = (
    "INSERT INTO spool_meta(name, value) VALUES (?, '1') "
    "ON CONFLICT(name) DO UPDATE SET "
    "value = CAST(CAST(value AS INTEGER) + 1 AS TEXT)")


def _read_meta(conn) -> dict:
    """#425 item 18 · ``spool_meta`` as a dict, on ``conn``: read three times."""
    return {row["name"]: row["value"] for row in
            conn.execute("SELECT name, value FROM spool_meta")}

#: iris-b1c item 14 · A ROW NOBODY CAN DELIVER: no key in plaintext AND no
#: fingerprint. ``_UNFINGERPRINTED`` wants a key to fingerprint, so such a row
#: was never touched and read "not fingerprinted yet" for good — and a row is
#: sent only under the ``(endpoint, key)`` pair it names, which this one names
#: none of. It is COUNTED and REPORTED (``stats()``, ``groups()``, doctor,
#: ``foxy spool status``/``drain``) and never dropped: the spool deletes nothing.
_UNFINGERPRINTABLE = "api_key = '' AND key_ref = ''"

#: #412 · rows ``_migrate_keys`` fingerprints, and separately blanks, per open.
#: An open can be on the customer's thread. Measured on a 1.17.0 spool at the
#: 100 000-row cap (378-byte real payloads, 64.7 MB): median open 27 ms at 250
#: against 47 ms at 1000, and 400 opens to finish — the dispatcher opens each
#: path once a second, so under seven minutes idle and sooner under traffic.
#: The FIRST open also builds the two #412 indexes: 0.25 s, once. (The
#: all-in-one scrub this replaced cost 2.90 s on that first open.)
MIGRATE_BATCH = 250

#: #412 · the least time between two compaction ATTEMPTS on one file. See
#: :meth:`EventSpool.compact_if_pending` for why this is rate-limited at all.
COMPACT_RETRY_SECONDS = 3600.0

#: iris-b1b B4 · how long a compaction's closing checkpoint may wait for other
#: connections, in milliseconds. A reader holding a snapshot keeps the
#: VACUUM's pages out of the main file; the connection's 30 s busy timeout
#: stalled the delivery thread that long and then reported success anyway.
#: Two seconds is enough for any ordinary read to finish; past it, the
#: checkpoint is reported busy and the compaction stays owed.
COMPACT_CHECKPOINT_WAIT_MS = 2000

#: iris-b1b B5 · how often, in SQLite VM instructions, a compaction asks its
#: ``abort`` callable whether to stop. Once the answer is yes the VACUUM ends
#: within microseconds; a few thousand calls on the largest spool, which is
#: noise beside the rebuild itself. ⚠ Rework G9 · the count is kept per
#: statement, so a rebuild that finishes before its first check is never
#: asked — measured on real 1.18 spools: 0 calls at 50 rows, 1 at 100 — and
#: simply runs to the end, in about 10 ms here.
ABORT_CHECK_EVERY = 1000

#: #412 gate · THE FILE'S CEILING, as a multiple of the per-pair cap. The cap
#: counts per ``(endpoint, api_key)`` so that rows stranded under a rotated key
#: cannot starve the live one — but per pair ALONE, every new key got a fresh
#: allowance and a rotation during a long outage grew the file without limit
#: (and with it, the VACUUM). Twice the cap keeps both properties: one stranded
#: pair at its cap still leaves the live pair its whole allowance, and the file
#: can never exceed ``2 x spool_max_rows`` rows. Two or more stranded pairs CAN
#: now fill the file; that is refused loudly, reported by ``foxy doctor``, and
#: ``foxy spool drain`` / ``rekey`` are the way out — bounded and said, rather
#: than unbounded and silent.
FILE_CEILING_FACTOR = 2


class SpoolFull(RuntimeError):
    """The spool is at its row cap, so this event was REFUSED, not stored.

    ⚠ RAISED, AND THAT IS THE POINT. It travels up through
    ``AsyncDispatcher.submit`` into ``client.log_interaction``, whose blanket
    handler swallows it at ``log.debug`` under the default
    ``audit_required=False`` — telemetry still never breaks the host app — and
    converts it to ``AuditRequiredError`` under ``audit_required=True``, where
    the caller has asked to be told when an event is not durable. That is
    exactly true here: nothing was written.

    Carries the numbers rather than a sentence, so a caller that catches it can
    act on them.
    """

    def __init__(self, path: str, rows: int, cap: int, scope: str = "pair") -> None:
        what = ("for this key and endpoint, at its cap" if scope == "pair" else
                "in total, at the file's ceiling (twice the per-key cap; rows "
                "under keys this process does not hold count toward it, and "
                "`foxy spool status` lists them)")
        super().__init__(
            f"the Foxy Audit spool at {path} holds {rows} undelivered event(s) "
            f"{what} of {cap}; this event was "
            f"refused rather than stored. "
            f"Nothing already spooled has been discarded. Run `foxy doctor` to "
            f"see why delivery is not draining.")
        self.path = path
        self.rows = rows
        self.cap = cap
        self.scope = scope

# Its OWN generator, deliberately not the `random` module's shared one. A host
# application that calls random.seed() for its own reasons would otherwise make
# every Foxy client on the fleet draw the SAME retry delays — which is precisely
# the synchronisation this jitter exists to break. Unseeded, so it takes OS
# entropy, and no test can make it deterministic without saying so.
_jitter = random.Random()


def retry_delay(attempts: int) -> float:
    """Seconds to wait before retry number ``attempts``. EQUAL JITTER.

    Capped exponential is right and was already here; what it lacked is spread.
    The failure mode is not one client backing off — it is a BACKEND OUTAGE:
    every client in the fleet fails at the same moment, follows the same
    deterministic curve, and returns in lockstep, so the backend comes up and is
    knocked straight over again by a synchronised herd, repeatedly.

    Equal jitter — half the delay fixed, half uniformly random — rather than
    full jitter (``uniform(0, d)``) or decorrelated:

    * full jitter spreads widest but can draw a delay near zero, so a client
      retries almost immediately into an outage that is still down. Here that
      is not merely wasteful: ``attempts`` is what drives the curve, so a burnt
      attempt makes the NEXT backoff longer than the outage warrants.
    * decorrelated jitter needs the previous delay, and the spool persists only
      ``attempts`` and ``next_attempt_at``. Storing another column would mean a
      schema migration in a spool already deployed on customer machines.
    * equal jitter keeps a guaranteed floor of half the intended wait and still
      spreads uniformly over the other half, which decorrelates the fleet.

    Stateless in ``attempts``, so a row's delay is drawn fresh each time from
    the same distribution rather than accumulating — rescheduling cannot make a
    row drift later and later on every pass. And the cap bounds the top, so no
    row is starved however many times it fails.
    """
    ceiling = min(RETRY_CAP_SECONDS, 2.0 ** min(max(attempts, 0), _MAX_DOUBLINGS))
    return ceiling / 2.0 + _jitter.uniform(0.0, ceiling / 2.0)


def default_path() -> str:
    configured = os.getenv("FOXY_SPOOL_PATH")
    if configured:
        return configured
    return str(Path.home() / ".foxy-audit" / "spool.sqlite3")


# 🔴 #412 · THE API KEY IS NOT STORED IN THE SPOOL. Up to 1.17.0 every row
# carried it in plaintext in `spool_events.api_key`, so the file — and every
# backup of it — held a live credential, and on Windows `chmod 0600` protected
# nothing. A row now carries `key_ref`: a one-way fingerprint of the
# `(endpoint, api_key)` pair it was enqueued under. The key itself lives only
# in the memory of a process that was CONFIGURED with it (`hold_key`, called by
# `enqueue` and by `dispatch.resume`), and `due()` hands out only rows whose
# pair this process holds.
#
# ⚠ SO A ROW IS DELIVERED UNDER EXACTLY THE KEY, TO EXACTLY THE ENDPOINT, IT WAS
# ENQUEUED UNDER — the same pair 1.17.0 sent it with — or not at all. A row
# spooled under a key or endpoint this process is not configured with (a
# rotated key, a re-pointed endpoint, another application sharing the default
# spool) is KEPT, never sent under a different key and never dropped, and it
# delivers when a process configured with that pair runs. Sending it under the
# current key would file one tenant's evidence in whichever org the current key
# belongs to; sending it to its old endpoint would put the key on a URL #413
# never checked. `stats()["awaiting_key"]` counts these, and `foxy doctor` says
# so. The fingerprint is domain-separated SHA-256; an API key is 256 bits of
# randomness, so it cannot be walked back.
_KEY_REF_DOMAIN = "foxy-audit/spool-key-ref/v1"
_held_keys: dict[str, str] = {}
_held_lock = threading.Lock()


# 🔴 iris-b1b rework 3 · W1 · THE HOST JUDGED IS THE HOST `requests` CONNECTS
# TO. Every rule about where the API key may go — #413's plain-http refusal,
# the loopback proxy carve-out, the backstop's opt-out list, the fingerprint
# below — read URLs with `urllib.parse.urlsplit`, and `requests` does not: it
# sends with `urllib3.util.parse_url`, and the two can disagree. urllib3 ends
# the authority at a backslash; urlsplit does not. For
# `http://evil.example\@127.0.0.1:8000` urlsplit read the host 127.0.0.1 and
# urllib3 reads evil.example — so the SDK judged loopback, switched proxies off
# for it, and `requests` put the bearer on the wire to evil.example (reproduced
# at a610c7a through the code door, the env door and the send-time backstop, a
# server on 127.0.0.2 standing in for the remote). So every reading of an
# endpoint comes through `read_endpoint`: urllib3's parse, the one `requests`
# sends with — and a URL the two parsers read differently is not read at all.
# `config` refuses it at every door, and `FOXY_ALLOW_INSECURE` does not unlock
# it: that opt-out accepts cleartext to a host the SDK can name, and this one
# it cannot.
#
# W10 · ONE READER, for `config` and this module alike. `normal_endpoint`
# re-implemented `config._split`, so a fix to one would have missed the other,
# and the backstop's opt-out list (fingerprinted here) and the loopback
# judgement (made there) could drift apart. Guarded by the tree scan
# `test_one_function_in_the_sdk_parses_a_url`.
#
# L79 · K2 (a), #773 · NO URL KEPT BY urllib.parse. urlsplit keeps each URL it
# splits: from Python 3.11 in an lru_cache round the function (128 entries),
# read past here through its `__wrapped__`; on 3.9 and 3.10 in the dict
# `urllib.parse._parse_cache` (20 entries; urllib/parse.py:94-95 and :533 at
# CPython's v3.9.25, :94-95 and :532 at v3.10.22), from which `_read` takes out
# after each split what a split made since its copy (`_take_out`; its key is the
# URL as urlsplit has cleaned it, so the entry cannot be named from here). So the
# Inspector's watch, which reads each URL the app uses through
# `_read.__wrapped__`, leaves it in no cache, and the delivery path keeps
# `_read`'s own.
#
# L79 rework 2 · N1 · NO LOCK. Two threads in `_read` at once (the hook reads
# URLs in every thread, and the delivery path's thread reads the endpoint here)
# each take out every entry made since their own copy, so neither puts back the
# other's URL, and nothing waits: a lock here would leave a forked child waiting
# forever on one another thread held at the fork, and the hook, in a thread that
# may hold the runtime's lock, would take the two in the other order.
_SPLIT = getattr(urlsplit, "__wrapped__", None)
_PARSE_CACHE = None if _SPLIT is not None else getattr(urllib.parse, "_parse_cache", None)


def _take_out(kept: dict) -> None:
    """L79 rework 2, N1 · on 3.9 and 3.10, after a split: every entry of
    urllib.parse's cache whose value is not the very one ``kept`` (the copy
    taken before the split) holds for its key: each one a split made since the
    copy, this thread's or another's. A split's miss always makes a new value,
    so an entry one thread took out and another's split made again is taken out
    by the split that made it. Nothing is put back."""
    for key, value in list(_PARSE_CACHE.items()):
        if kept.get(key) is not value:
            _PARSE_CACHE.pop(key, None)


def _comparable(host: str | None, idna: bool = False) -> str:
    """A host as both parsers' readings can be compared: lower-case, IPv6
    brackets off, an IPv6 zone's ``%25`` read as ``%`` (urllib3 decodes it),
    and — for urlsplit's reading — a non-ASCII name in the IDNA form urllib3
    gives it."""
    host = (host or "").lower().replace("%25", "%")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if idna and not host.isascii():
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            pass                    # left unequal: refused, never guessed at
    return host


@functools.lru_cache(maxsize=256)
def _read(text: str):
    """``(parts, problem, hosts)``: ``read_endpoint``'s two, and the host each
    parser reads (L79, K2 b): one when they agree, both when they read the URL
    differently (``"ambiguous"``), none when it cannot be read. urllib.parse
    keeps no URL it reads (K2 a, above)."""
    try:
        parts = parse_url(text)
        if _SPLIT is not None:
            split = _SPLIT(text)
        else:
            kept = None if _PARSE_CACHE is None else _PARSE_CACHE.copy()
            try:
                split = urlsplit(text)
            finally:
                if kept is not None:
                    _take_out(kept)
        split_port = split.port
    except (LocationParseError, ValueError):
        return None, "malformed", ()
    # No scheme to urllib3 means `requests` refuses the URL before connecting
    # anywhere (MissingSchema), so there is no destination to disagree about —
    # and a relative `Location` header reads here as what it is.
    if parts.scheme and (
            parts.scheme != split.scheme.lower()
            or _comparable(parts.host) != _comparable(split.hostname, idna=True)
            or parts.port != split_port):
        return None, "ambiguous", tuple(host for host in (parts.host, split.hostname) if host)
    return parts, None, (parts.host,) if parts.host else ()


def read_endpoint(url):
    """``(parts, problem)``: ``url`` as ``requests`` will read it.

    ``parts`` is urllib3's ``Url`` — scheme and host lower-case, an IPv6 host in
    brackets, a non-ASCII name in IDNA form — and ``problem`` is None. Or
    ``parts`` is None and ``problem`` says why: ``"malformed"``, a URL that
    cannot be read (``urlsplit`` raises a bare ValueError on ``http://[::1``);
    ``"ambiguous"``, one the two parsers read differently. Stripped, as the
    configured endpoint is. Cached: the delivery path fingerprints its endpoint
    on every event, and a process only ever has a few."""
    return _read(str(url).strip())[:2]


def shown_endpoint(url) -> str:
    """An endpoint as an operator may see it: scheme, host, port and path.

    🔴 iris-b1b rework 3 · W7 · NEVER ITS USERINFO. ``foxy spool status`` (plain
    and ``--json``), the rekey plan and drain's summary printed a row's
    endpoint as stored, so ``https://svc:<secret>@gateway…`` put the secret on
    the operator's screen, in their scrollback and in whatever collected the
    output — at a610c7a, all four. ``_refusal`` and ``redirect_refusal`` already
    show a host only, for this reason. ``****@`` marks where userinfo was, so
    two groups that differ only there do not read as one; the query goes too,
    since it can carry a token as well. A URL that cannot be read loses
    everything in its authority up to the last ``@``, under either reading."""
    parts, _problem = read_endpoint(url)
    if parts is not None and parts.scheme:
        port = f":{parts.port}" if parts.port is not None else ""
        return (f"{parts.scheme}://{'****@' if parts.auth else ''}"
                f"{parts.host or ''}{port}{parts.path or ''}")
    text = str(url).strip()
    start = text.find("//") + 2 if "//" in text else 0
    ends = [i for i in (text.find(c, start) for c in "/?#") if i != -1]
    at = text.rfind("@", start, min(ends, default=len(text)))
    if at != -1:
        text = f"{text[:start]}****{text[at:]}"
    return text.split("?", 1)[0].split("#", 1)[0]


#: A URL inside free text: a scheme, ``://``, then everything up to whitespace or
#: a quote. What ``shown_text`` hands to ``shown_endpoint``.
_URL_IN_TEXT = re.compile(r"[A-Za-z][A-Za-z0-9+.\-]*://[^\s'\"<>]+")


def shown_text(text, *endpoints) -> str:
    """A message as an operator — or a log — may see it: every URL in it passed
    through :func:`shown_endpoint`, so none carries its userinfo.

    iris-b1c item 11 · THE SAME REDACTION, APPLIED TO FREE TEXT. Rework 3 · W7
    kept userinfo off every endpoint the CLI prints, but an exception's own
    message can carry the URL too — `requests`' ``InvalidURL`` quotes the URL it
    could not parse — and that text went into ``last_error`` (the row's and the
    dispatcher's, both printed by ``foxy doctor``) and the delivery log. Not a
    second redaction: each URL is shown the way ``shown_endpoint`` shows it.
    ``endpoints`` are replaced first, verbatim, for a message that quotes one
    without its scheme."""
    text = str(text)
    for endpoint in endpoints:
        if endpoint and str(endpoint) in text:
            text = text.replace(str(endpoint), shown_endpoint(endpoint))
    # #441 · exact: no URL can match without "://", and the pattern is quadratic on a
    # long run of scheme characters. It only ever reads the SDK's own exception text.
    if "://" not in text:
        return text
    return _URL_IN_TEXT.sub(lambda found: shown_endpoint(found.group(0)), text)


def normal_endpoint(endpoint: str) -> str:
    """The spelling of an ingest URL that the fingerprint is taken over.

    #412 gate · ``key_ref`` hashed the RAW string, so ``HTTPS://API.EXAMPLE``
    and ``https://api.example:443`` — the same server — fingerprinted
    differently, and a config respelt that way stranded its whole backlog. So:
    scheme and host lower-cased, the scheme's default port dropped, a trailing
    slash dropped, surrounding whitespace dropped — read by ``read_endpoint``
    (rework 3 · W10), so the spelling names the server ``requests`` sends to.
    Path case is left alone — a server may treat it as significant. A URL that
    cannot be read, or has no scheme, is used as typed: it will never deliver,
    and there is nothing to agree with."""
    text = str(endpoint).strip()
    parts, _problem = read_endpoint(text)
    if parts is None or not parts.scheme:
        return text
    host = parts.host or ""
    if parts.port is not None and parts.port != {"http": 80, "https": 443}.get(parts.scheme):
        host = f"{host}:{parts.port}"
    netloc = f"{parts.auth}@{host}" if parts.auth else host
    return (f"{parts.scheme}://{netloc}{(parts.path or '').rstrip('/')}"
            + (f"?{parts.query}" if parts.query else "")
            + (f"#{parts.fragment}" if parts.fragment else ""))


def key_ref(endpoint: str, api_key: str) -> str:
    """The fingerprint a row stores in place of the key it was enqueued under."""
    return hashlib.sha256(
        f"{_KEY_REF_DOMAIN}\0{normal_endpoint(endpoint)}\0{api_key}".encode("utf-8")
    ).hexdigest()


def hold_key(endpoint: str, api_key: str) -> str:
    """Let this process deliver rows enqueued under ``(endpoint, api_key)``.

    In memory only, for the life of the process — the config object this came
    from already holds the key, so this adds no copy anywhere a copy was not."""
    return _hold(key_ref(endpoint, api_key), api_key)


def _hold(ref: str, api_key: str) -> str:
    """:func:`hold_key` for a fingerprint already taken. #425 item 9 ·
    ``enqueue`` took the same one twice per event."""
    if api_key:
        with _held_lock:
            _held_keys[ref] = api_key
    return ref


def _held() -> dict[str, str]:
    with _held_lock:
        return dict(_held_keys)


def _compaction_view(meta: dict[str, str]) -> dict[str, Any]:
    """The compaction debt, read from ``spool_meta``.

    ``error`` is reported only while the debt it was recorded against is the
    debt still owed (#412 gate item 8): an error from an attempt at generation
    N says nothing once N has been compacted, or once blanking has moved the
    debt on to N+1 that nobody has tried yet."""
    generation = int(meta.get("scrub_generation", 0))
    pending = generation > int(meta.get("compacted_generation", 0))
    error = meta.get("compaction_error") or None
    if not pending or str(generation) != meta.get("compaction_error_generation"):
        error = None
    return {"pending": pending, "error": error, "generation": generation,
            "attempted_at": float(meta.get("compaction_attempted_at", 0))}


# #412 · OWNER-ONLY ON WINDOWS TOO. `os.chmod(path, 0o600)` is a no-op there
# beyond the read-only bit, so the spool carried whatever ACL its directory
# handed down — for a `FOXY_SPOOL_PATH` under `C:\ProgramData` or a shared
# drive, readable by every local user. This writes a PROTECTED DACL (no
# inherited entries) with a single full-control entry for the file's owner,
# through ctypes and advapi32: no new dependency. (The wheel's runtime
# dependencies are `requests` and, since iris-b1c item 17, the `urllib3` that
# `read_endpoint` imports directly — declared with the range `requests` itself
# requires, so it adds nothing `requests` does not already install.) SYSTEM and administrators keep what
# their privileges give them regardless of any DACL, exactly as root does over
# a 0600 file on POSIX.
#
# 🔴 iris-b1b rework 2 · C2 · ONLY ON A FILE THIS PROCESS'S USER OWNS. The entry
# used to name the user RUNNING this process, whoever owned the file: an admin
# running `foxy doctor` or `foxy spool …` on a service's spool rewrote it to
# the admin alone — whenever the directory's inherited entries gave them
# WRITE_DAC — and the service could no longer open its own spool. POSIX never
# does this: a non-owner's chmod fails. So the owner is read from the file
# first; a file someone else owns, or whose owner cannot be read, keeps the
# access it has. A spool this process creates is owned by its user — checked
# at 7fde74b, not elevated — and still ends owner-only. An ELEVATED creator's
# files are owned by BUILTIN\Administrators, not by its user, so they are
# left as they are: never locked out, not owner-only either.
#
# #425 item 15 · UNLESS THIS PROCESS CREATED THEM. Left as they were, every
# spool an elevated process made kept its directory's inherited access — for a
# `FOXY_SPOOL_PATH` under `C:\ProgramData`, readable by every local user. Now a
# file owned by BUILTIN\Administrators that THIS process, running elevated,
# created gets a protected DACL with two entries: full control for
# Administrators, and for the user this process runs as, so the same person can
# still open it without elevation. Other local users lose access, which is the
# point. A file this process did not create keeps C2's rule, because an
# administrator running `foxy doctor` elevated is elevated too, and an elevated
# service's files are also owned by Administrators. `_windows_dacl` is the
# whole decision; `_create_spool_file` is how a process knows it created one.
#
# #457 · AND AFTER A RESTART, A SPOOL THAT ALREADY CARRIES THIS USER'S TWO
# ENTRIES. SQLite deletes `-wal` and `-shm` at its last close and recreates them
# in whichever process opens next, so a restarted elevated process, which did
# not create the spool, left the siblings it recreated with the directory's
# inherited access. A spool file whose protected DACL is exactly Administrators
# and this user is now treated as this user's own (`_carries_this_users_dacl`),
# so the same user's next elevated process secures its siblings too. C2 holds:
# only this SDK writes that DACL, and this user already has full control of the
# file; a service's spool names the service's account, not this user.
#
# iris-b1b B2 · ONE FILE ID PER PATH, NOT ONE ENTRY PER FILE EVER SEEN. SQLite
# deletes and recreates `-wal`/`-shm` between the SDK's per-operation
# connections, each recreation has a new file id, and a set of `(path, id)`
# pairs grew forever: 1,303 entries for one spool after 600 submits, measured
# at `d094286` — a leak inside the customer's long-running process. Keyed by
# path, it holds at most three entries per spool (file, -wal, -shm); a
# recreated file still has a new id, so it is still re-secured.
_secured: dict[str, int] = {}
_user_sid: str | None = None
# #425 item 15 · the well-known SID an elevated process's new files are owned by.
_ADMINISTRATORS_SID = "S-1-5-32-544"
_elevated: bool | None = None
# #425 item 15 · a spool file THIS process created, and its -wal and -shm, each
# mapped to (that spool file, the file id it had when created). By path, like
# `_secured`: at most three entries for each spool this process created.
_created_here: dict[str, tuple[str, int]] = {}
_created_lock = threading.Lock()
# #425 item 15 · the paths already announced at INFO: each is said once.
_announced: set[str] = set()


def _windows_user_sid() -> str:
    import ctypes
    from ctypes import wintypes
    global _user_sid
    if _user_sid is not None:
        return _user_sid
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD)]
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008,  # TOKEN_QUERY
                                     ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size = wintypes.DWORD(0)
        # The size probe is EXPECTED to fail (ERROR_INSUFFICIENT_BUFFER) and
        # report the size; a probe that reports nothing is a real failure, and
        # a zero-length buffer below would raise ValueError, not OSError.
        advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))  # TokenUser
        if size.value < ctypes.sizeof(ctypes.c_void_p):
            raise ctypes.WinError(ctypes.get_last_error())
        buf = ctypes.create_string_buffer(size.value)
        if not advapi32.GetTokenInformation(token, 1, buf, size, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        # TOKEN_USER begins with SID_AND_ATTRIBUTES, which begins with the PSID.
        sid = ctypes.c_void_p.from_buffer(buf).value
        text = ctypes.c_void_p()
        if not advapi32.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            _user_sid = ctypes.wstring_at(text.value)
        finally:
            kernel32.LocalFree(text)
    finally:
        kernel32.CloseHandle(token)
    return _user_sid


def _windows_elevated() -> bool:
    """#425 item 15 · Is this process's token elevated? ``GetTokenInformation``
    with ``TokenElevation`` (class 20, a single DWORD), through the token
    ``_windows_user_sid`` reads. Cached: a process's elevation never changes.
    Raises OSError when it cannot tell; the caller then leaves the file as it is."""
    import ctypes
    from ctypes import wintypes
    global _elevated
    if _elevated is not None:
        return _elevated
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD)]
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0008,  # TOKEN_QUERY
                                     ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        elevation, size = wintypes.DWORD(), wintypes.DWORD()   # TOKEN_ELEVATION
        if not advapi32.GetTokenInformation(token, 20, ctypes.byref(elevation),  # TokenElevation
                                            ctypes.sizeof(elevation), ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        _elevated = bool(elevation.value)
    finally:
        kernel32.CloseHandle(token)
    return _elevated


def _windows_dacl(owner: str, user: str, elevated: bool, created_here: bool) -> str | None:
    """#425 item 15 · THE WHOLE DECISION: the SDDL to write on a spool file, or
    None to leave its access as it is. Pure, so every case is tested directly.

      the owner is the running user        D:P(A;;FA;;;<user>), as since C2
      the owner is Administrators          D:P(A;;FA;;;S-1-5-32-544)(A;;FA;;;<user>),
      (S-1-5-32-544), this process is      so the same person can still open it
      elevated, and it created the file    without elevation
      anything else                        None: never another account's file (C2)

    ``created_here`` is what keeps C2 true in the second row: an administrator
    running ``foxy doctor`` elevated is elevated too, and the files of an
    elevated service are Administrators-owned as well. #457 · it is also true
    for a spool file that already carries, exactly, the DACL this row writes for
    this user (:func:`_carries_this_users_dacl`): a restarted process did not
    create it, but it is this user's own."""
    if owner == user:
        return f"D:P(A;;FA;;;{owner})"
    if owner == _ADMINISTRATORS_SID and elevated and created_here:
        return f"D:P(A;;FA;;;{_ADMINISTRATORS_SID})(A;;FA;;;{user})"
    return None


def _created_by_this_process(path: str) -> bool:
    """#425 item 15 · Did THIS process create the spool ``path`` belongs to (the
    file itself, or its ``-wal`` or ``-shm``), and is that spool file still the one
    it created, with the same file id? SQLite deletes the siblings at its last
    close and recreates them at the next open, in whichever process opens next,
    so they cannot be told apart by who made them. They hold the main file's
    pages, so they get the same answer as the main file."""
    with _created_lock:
        entry = _created_here.get(path)
    if entry is None:
        return False
    spool_file, file_id = entry
    try:
        return os.stat(spool_file).st_ino == file_id
    except OSError:
        return False


def _is_this_users_elevated_dacl(sddl: str, user: str) -> bool:
    """#457 · Is ``sddl`` exactly the DACL :func:`_windows_dacl` writes for
    ``user`` on a file Administrators own? Protected, two full-control entries,
    Administrators then the user, nothing else. Windows reads it back with
    Administrators as its alias ``BA``; the SID spelling the SDK writes is
    accepted too. Pure."""
    return sddl in (f"D:P(A;;FA;;;BA)(A;;FA;;;{user})",
                    f"D:P(A;;FA;;;{_ADMINISTRATORS_SID})(A;;FA;;;{user})")


def _file_dacl_sddl_windows(path: str) -> str:
    """The DACL of ``path`` as SDDL, read from the file. Raises OSError when it
    cannot be read."""
    import ctypes
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD,
        *[ctypes.POINTER(ctypes.c_void_p)] * 5]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
        ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    dacl, sd = ctypes.c_void_p(), ctypes.c_void_p()
    # SE_FILE_OBJECT, DACL_SECURITY_INFORMATION; as for the owner, `dacl`
    # points into `sd`, which is freed last.
    status = advapi32.GetNamedSecurityInfoW(path, 1, 0x00000004, None, None,
                                            ctypes.byref(dacl), None, ctypes.byref(sd))
    if status:
        raise ctypes.WinError(status)
    try:
        text = ctypes.c_void_p()
        if not advapi32.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                sd, 1, 0x00000004, ctypes.byref(text), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.wstring_at(text.value)
        finally:
            kernel32.LocalFree(text)
    finally:
        kernel32.LocalFree(sd)


def _carries_this_users_dacl(path: str, user: str) -> bool:
    """#457 · Does the spool file ``path`` belongs to (the file itself, or the
    spool beside its ``-wal`` or ``-shm``) carry exactly the DACL this SDK writes
    for ``user`` when Administrators own it? Then it is this user's own spool,
    whoever opened it first since the restart. Any failure to read it is a no:
    a file whose DACL cannot be read keeps the access it has (C2)."""
    for suffix in ("-wal", "-shm"):
        if path.endswith(suffix):
            path = path[: -len(suffix)]
            break
    try:
        return _is_this_users_elevated_dacl(_file_dacl_sddl_windows(path), user)
    except Exception:                         # noqa: BLE001: a no, never a raise
        return False


def _create_spool_file(path: str) -> None:
    """#425 item 15 · ON WINDOWS, CREATE A NEW SPOOL FILE EXCLUSIVELY, so this
    process knows it made it. ``sqlite3.connect`` creates a missing file
    silently, and afterwards nothing can say which process did. An ``O_CREAT |
    O_EXCL`` open is atomic: of any number of racing openers, exactly one is the
    creator. SQLite then opens the empty file as an empty database.

    The record is written under the lock ``_created_by_this_process`` reads
    through, so no thread of this process can judge the new file before its
    creator has recorded it. Anything but a clean create (the file already
    exists, or cannot be made) is left to ``sqlite3.connect``, which reports it
    as before. POSIX needs none of this: ``chmod`` never asks who created a file."""
    if sys.platform != "win32" or os.path.exists(path):
        return
    with _created_lock:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_BINARY", 0),
                         0o600)
        except OSError:
            return
        os.close(fd)
        try:
            file_id = os.stat(path).st_ino
        except OSError:
            return
        for candidate in (path, path + "-wal", path + "-shm"):
            _created_here[candidate] = (path, file_id)


def _file_owner_sid_windows(path: str) -> str:
    """The SID of the file's owner, read from the file itself. Raises OSError
    when it cannot be read — the caller then leaves the file as it is."""
    import ctypes
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    advapi32.GetNamedSecurityInfoW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_int, wintypes.DWORD,
        *[ctypes.POINTER(ctypes.c_void_p)] * 5]
    advapi32.GetNamedSecurityInfoW.restype = wintypes.DWORD
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    owner, sd = ctypes.c_void_p(), ctypes.c_void_p()
    # SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION. It returns the error code,
    # not a BOOL, and `owner` points INTO `sd`, so `sd` is freed last.
    status = advapi32.GetNamedSecurityInfoW(path, 1, 0x00000001, ctypes.byref(owner),
                                            None, None, None, ctypes.byref(sd))
    if status:
        raise ctypes.WinError(status)
    try:
        if not owner.value:
            raise OSError(f"{path} carries no owner")
        text = ctypes.c_void_p()
        if not advapi32.ConvertSidToStringSidW(owner, ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.wstring_at(text.value)
        finally:
            kernel32.LocalFree(text)
    finally:
        kernel32.LocalFree(sd)


def _restrict_to_owner_windows(path: str) -> None:
    owner = _file_owner_sid_windows(path)
    user = _windows_user_sid()
    # #425 item 15 · elevation and "created here" are asked only when they can
    # change the answer: for a file Administrators own, in an elevated process.
    # #457 · "created here" includes a spool already carrying this user's DACL.
    elevated = owner == _ADMINISTRATORS_SID and _windows_elevated()
    sddl = _windows_dacl(owner, user, elevated=elevated,
                         created_here=elevated and (_created_by_this_process(path)
                                                    or _carries_this_users_dacl(path, user)))
    if sddl is None:
        log.debug("foxy-audit: %s is not owned by this process's user, nor a "
                  "file this process created elevated; its access is left as it is",
                  path)
        return
    import ctypes
    from ctypes import wintypes
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
        ctypes.c_void_p]
    advapi32.SetFileSecurityW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p]
    sd = ctypes.c_void_p()
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(sd), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        # DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION
        if not advapi32.SetFileSecurityW(path, 0x00000004 | 0x80000000, sd):
            raise ctypes.WinError(ctypes.get_last_error())
    finally:
        kernel32.LocalFree(sd)
    if owner != user:
        # #425 item 15 · SAID ONCE PER PATH: the -wal and -shm are recreated all
        # the time, and each recreation is locked down again without a word.
        with _created_lock:
            first = path not in _announced
            _announced.add(path)
        if first:
            log.info("foxy-audit: %s belongs to this user's spool and was made by a "
                     "process running elevated, so the Administrators group owns it; "
                     "it is now restricted to Administrators and this process's user "
                     "(%s), and other local users cannot open it", path, user)


def _restrict_to_owner(path: str) -> None:
    """Owner-only access to the spool file and its WAL/SHM siblings.

    Best effort, like the chmod it extends: a filesystem with no ACLs (FAT, some
    network shares) must not stop delivery over it. On Windows each path is
    secured again only when its file id has changed — a file SQLite recreated —
    so the per-second flush pass does not rewrite a security descriptor it
    already wrote, and the cache stays at one id per path. A file another user
    owns is left as it is, and that decision is cached the same way; an owner
    that could not be read is tried again, like any other failure. #425 item 15 ·
    a file the Administrators group owns is rewritten only when this process,
    running elevated, created it (``_windows_dacl``).

    🔴 NOTHING HERE MAY RAISE INTO THE HOST. The ``chmod`` this extends could
    only raise OSError; a ctypes path can raise ValueError, TypeError,
    AttributeError — a hardening step that takes the customer's process down
    is worse than the exposure it hardens against. So the boundary is
    ``Exception``, logged, never propagated."""
    for candidate in (path, path + "-wal", path + "-shm"):
        try:
            if sys.platform != "win32":
                os.chmod(candidate, 0o600)
                continue
            file_id = os.stat(candidate).st_ino
            if _secured.get(candidate) == file_id:
                continue
            _restrict_to_owner_windows(candidate)
            _secured[candidate] = file_id
        except FileNotFoundError:
            continue
        except Exception as exc:                 # noqa: BLE001 — see docstring
            log.debug("foxy-audit: could not restrict %s to its owner (%s)",
                      candidate, type(exc).__name__)


#: Columns added to ``spool_events`` after the CREATE shipped, in the order
#: they were added. AN EXISTING FILE GETS THEM BY ALTER, NEVER BY RELYING ON THE
#: CREATE: spool files already exist on customer machines and ``CREATE TABLE IF
#: NOT EXISTS`` would leave every one of them a column short.
#:
#: iris-b1b rework 5 · U1 · A NEW FILE IS CREATED WITH THEM, from this very
#: tuple, so it is born complete: a ``spool_events`` without ``key_ref`` can then
#: only be a file written before 1.18.0 — which is what ``_init_db`` needs to
#: know, to record the compaction such a file owes.
_ADDED_COLUMNS = (
    ("enqueued_at", "enqueued_at REAL NOT NULL DEFAULT 0"),
    ("leased_until", "leased_until REAL NOT NULL DEFAULT 0"),
    # #337 · WHO holds the lease — "<pid>:<worker generation>" for a delivery
    # thread, "<pid>:caller" for a `wait=True` caller's own pass — so a waiter
    # can ask whether THAT holder is alive rather than whether this
    # dispatcher's current thread happens to be. Empty when nobody holds it.
    ("leased_by", "leased_by TEXT NOT NULL DEFAULT ''"),
    # #412 · the fingerprint of the `(endpoint, api_key)` pair a row was
    # enqueued under, in place of the key itself. See `key_ref`.
    ("key_ref", "key_ref TEXT NOT NULL DEFAULT ''"),
)


class EventSpool:
    def __init__(self, path: str | None = None, max_rows: int | None = None,
                 receipt_ttl: float | None = None) -> None:
        self.path = str(path or default_path())
        # `None` means "the default"; 0 (or any non-positive value) means OFF,
        # which is how a customer who would rather have an unbounded spool than
        # a refused write says so. The two are different answers and the config
        # has to be able to express both.
        # #334.4 · THE SAME RULE AS config._row_cap, AT THE CODE DOOR. A
        # fractional cap below one row is still a request for a cap, and
        # `int(0.5)` is 0, which this class reads as the cap being OFF — so a
        # direct `EventSpool(path, max_rows=0.5)` silently unbounded the file it
        # was asked to bound tightly. One row is the tightest cap a row count
        # can express; 0 stays 0 (the exact spelling of "off"); everything at
        # or above one row is truncated as before.
        if max_rows is None:
            self.max_rows = DEFAULT_MAX_ROWS
        elif 0 < float(max_rows) < 1:
            self.max_rows = 1
        else:
            self.max_rows = int(max_rows)
        self.receipt_ttl = (DEFAULT_RECEIPT_TTL_SECONDS if receipt_ttl is None
                            else float(receipt_ttl))
        # 0 stays "off" for both bounds; see FILE_CEILING_FACTOR.
        self.file_max_rows = self.max_rows * FILE_CEILING_FACTOR
        parent = Path(self.path).parent
        parent.mkdir(parents=True, exist_ok=True)
        # #425 item 15 · a file this process creates, it creates knowingly.
        _create_spool_file(self.path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        # Redundant on purpose, and known to be: sqlite3.connect(timeout=30.0)
        # already installs exactly this busy timeout (verified — the pragma
        # reads back 30000 before this line runs). It stays as an explicit
        # statement of intent, so the waiting behaviour does not silently
        # depend on one keyword argument. Its POSITION is therefore cosmetic;
        # nothing below is unprotected without it.
        conn.execute("PRAGMA busy_timeout=30000")
        # WAL is a PERSISTENT property of the database FILE, so it only ever has
        # to be set once. Re-asserting it on every connect was not free.
        #
        # A journal-mode CHANGE is strictly more exclusive than an ordinary
        # statement: it is blocked by any other connection holding even a SHARED
        # READ lock, where a normal read or write only conflicts with a writer.
        # Measured — a single idle reader inside an open transaction is enough
        # to make `PRAGMA journal_mode=WAL` wait out the whole busy timeout and
        # then fail with "database is locked", while the same connection's
        # ordinary reads and writes go through.
        #
        # So doing it on EVERY open made every open another chance to collide
        # with a concurrent opener. That is a real defect and not merely a test
        # one: the decorator writes on the caller's thread while the dispatcher
        # flushes on its own, which is the normal steady state of a busy
        # application, and a raise here costs the audit event. Measured on the
        # previous implementation, 8 threads opening one fresh spool: 34 of 320
        # opens raised. With the read-first form below: 0 of 320.
        #
        # The window is a file still in DELETE mode — a brand-new spool, during
        # _init_db — because once it is WAL there is no change left to make.
        # Reading the mode is an ordinary read, so it only waits for writers.
        # Losing the race to set it is tolerated rather than raised: the opener
        # that won set this very same value, and any that lost will find the
        # file already in WAL. Measured over 40 concurrent rounds, the file
        # ended in WAL every time.
        if (conn.execute("PRAGMA journal_mode").fetchone()[0] or "").lower() != "wal":
            try:
                conn.execute("PRAGMA journal_mode=WAL")
            except sqlite3.OperationalError:
                pass
        _restrict_to_owner(self.path)
        return conn

    @contextmanager
    def _connection(self):
        """Commit and close every SQLite handle, including on Windows."""
        conn = self._connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS spool_events (
                    event_id TEXT PRIMARY KEY,
                    endpoint TEXT NOT NULL,
                    api_key TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    client_seq INTEGER NOT NULL,
                    payload TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    next_attempt_at REAL NOT NULL DEFAULT 0,
                    last_error TEXT,
                    """ + ",\n                    ".join(ddl for _column, ddl in _ADDED_COLUMNS) + """
                );
                CREATE INDEX IF NOT EXISTS ix_spool_due
                    ON spool_events(next_attempt_at);
                CREATE TABLE IF NOT EXISTS spool_client_state (
                    client_id TEXT PRIMARY KEY,
                    next_seq INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS spool_identity (
                    identity_key TEXT PRIMARY KEY,
                    client_id TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS spool_receipts (
                    event_id TEXT PRIMARY KEY,
                    receipt TEXT NOT NULL,
                    received_at REAL NOT NULL
                );
                CREATE INDEX IF NOT EXISTS ix_spool_receipts_age
                    ON spool_receipts(received_at);
                CREATE TABLE IF NOT EXISTS spool_meta (
                    name TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );
                """
            )
            # WHEN THE EVENT WAS FIRST SPOOLED, added for #327's health readout:
            # "how long has my oldest undelivered event been stuck" is the one
            # number that tells a customer their evidence is not arriving, and
            # no column here could answer it. `next_attempt_at` is 0 until the
            # first failure and then a FUTURE time, so it is not an age.
            #
            # ⚠ ADDED BY ALTER, NOT BY CHANGING THE CREATE ABOVE. Spool files
            # already exist on customer machines and `CREATE TABLE IF NOT
            # EXISTS` would leave every one of them without the column. The
            # default is 0 rather than `time.time()` because a row that predates
            # this version has an UNKNOWN enqueue time, and stamping it "now"
            # would report a month-old backlog as fresh — the health readout
            # treats 0 as unknown and says so, which is the honest answer.
            #
            # `leased_until` is the SECOND of these and the reason this became a
            # loop; :meth:`due` says why it is a column of its own.
            #
            # ⚠ THE READ AND THE ALTER ARE NOT ONE ATOMIC STEP, and losing that
            # race is TOLERATED rather than raised — the same answer, for the
            # same reason, as the WAL pragma above. Eight threads opening one
            # fresh spool had seven opens fail with "duplicate column name"
            # (caught by test_spool_concurrent_open), because every one of them
            # read the pragma before any of them had run the ALTER. Serialising
            # with BEGIN IMMEDIATE would put a write lock on EVERY open, which
            # is precisely the defect the WAL comment describes. The thread that
            # won added this exact column with this exact definition, so a loser
            # finding it already there has nothing left to do.
            columns = {row["name"] for row in
                       conn.execute("PRAGMA table_info(spool_events)")}
            for column, ddl in _ADDED_COLUMNS:
                if column in columns:
                    continue
                # 🔴 iris-b1b rework 5 · U1 · A FILE WRITTEN BEFORE 1.18.0 OWES A
                # COMPACTION, whatever the migration blanks. Every row that
                # version delivered was DELETEd without zeroing, so its key sits
                # on in freed pages — and debt used to be recorded only when
                # blanking happened, which a spool that had delivered everything
                # (the ordinary upgrade) never does. Reproduced at 64b932d: 300
                # delivered rows left 318 copies of the key, 1.18's first open
                # left 56 with no debt, and `foxy spool compact` said "clean".
                # Such a file is the one whose key_ref this open has to ADD (a
                # new file is created with it, above). The ALTER and the debt
                # commit together, under the write lock, so a crash cannot add
                # the column without the debt — and when two openers race, the
                # loser's ALTER fails as a duplicate: the debt is recorded once.
                upgrading = column == "key_ref"
                try:
                    if upgrading:
                        conn.execute("BEGIN IMMEDIATE")
                    conn.execute(f"ALTER TABLE spool_events ADD COLUMN {ddl}")
                    if upgrading:
                        conn.execute(_BUMP_SCRUB_GENERATION)
                except sqlite3.OperationalError as exc:
                    # Narrow on purpose: anything that is NOT the race — a
                    # locked database, a corrupt file — must still be loud.
                    if "duplicate column" not in str(exc).lower():
                        raise
            # #412 · the per-pair row cap counts by key_ref, and stats and the
            # CLI group by it.
            conn.execute("CREATE INDEX IF NOT EXISTS ix_spool_key_ref "
                         "ON spool_events(key_ref)")
            # #412 · THE ROWS STILL HOLDING A PLAINTEXT KEY, by key_ref, so
            # both migration queries are index seeks — the un-fingerprinted
            # ones (key_ref '') and the ones this process holds — and neither
            # walks the rows it must leave alone.
            conn.execute("CREATE INDEX IF NOT EXISTS ix_spool_plaintext_by_ref "
                         "ON spool_events(key_ref) WHERE api_key != ''")
        self._migrate_keys()

    def _migrate_keys(self, batch: int = MIGRATE_BATCH) -> int:
        """#412 · the upgrade path for rows written by 1.17.0 or older.

        Such a row holds its key in plaintext. Two bounded steps, run on EVERY
        open because a pre-1.18.0 process sharing the file may still be
        writing them:

          1. FINGERPRINT: fill ``key_ref`` from the row's own endpoint and key.
             Harmless to any reader; lets ``awaiting_key`` and the per-pair
             cap see the row.
          2. BLANK the key — ONLY FOR ROWS WHOSE PAIR THIS PROCESS HOLDS.
             🔴 The first version blanked every plaintext row, and a
             still-running 1.17 process reads ``row["api_key"]`` to send its
             own rows: it would POST an empty bearer and 401 forever, while this
             process — not holding that key — would never send them either.
             Evidence nobody could deliver. A row is blanked only when THIS
             process can deliver it; a row owned by a key nobody here holds
             keeps its plaintext until a process holding that key blanks it.

        No row is deleted, moved or re-sequenced — the spool is the durability
        guarantee. Each step is capped at ``batch`` rows, so an open — which
        may be on the customer's thread — does a few milliseconds of work and
        a large backlog migrates over successive opens. Blanking bumps
        ``scrub_generation`` in ``spool_meta`` IN THE SAME TRANSACTION, which is
        what makes :meth:`compact_if_pending` know the file needs compacting
        even if the process dies the next instant. Returns rows blanked.
        """
        held = tuple(_held())
        marks = ",".join("?" * len(held))
        with self._connection() as conn:
            if not self._migration_owed(conn, held):
                return 0
            conn.execute("PRAGMA secure_delete=ON")
            conn.execute("BEGIN IMMEDIATE")
            self._fingerprint_batch(conn, batch)
            blanked = 0
            if held:
                blanked = conn.execute(
                    "UPDATE spool_events SET api_key = '' WHERE rowid IN "
                    "(SELECT rowid FROM spool_events WHERE api_key != '' AND "
                    f"key_ref IN ({marks}) LIMIT ?)", held + (batch,)).rowcount
            if blanked > 0:
                conn.execute(_BUMP_SCRUB_GENERATION)
            return blanked

    @staticmethod
    def _migration_owed(conn: sqlite3.Connection, held: tuple) -> bool:
        """Does the per-open migration still have work here: a row to
        fingerprint, or a plaintext key under a pair this process holds?

        ONE definition, read by ``_migrate_keys`` and by
        :meth:`migration_pending` — the dispatcher's first compaction waits for
        it (iris-b1c item 2). Two EXISTS rather than one OR, so each stays a
        seek on the partial index ``ix_spool_plaintext_by_ref``."""
        marks = ",".join("?" * len(held))
        return bool(conn.execute(
            f"SELECT EXISTS (SELECT 1 FROM spool_events WHERE {_UNFINGERPRINTED}) "
            f"OR EXISTS (SELECT 1 FROM spool_events WHERE api_key != '' "
            f"AND key_ref IN ({marks}))", held).fetchone()[0])

    def migration_pending(self) -> bool:
        """True while opens of this file still have rows to fingerprint or to
        blank (``_migrate_keys``). iris-b1c item 2 · a compaction run before that
        work ends is spent on a file the next opens make dirty again — and the
        hourly rate limit then holds back the one that would have cleaned it."""
        with self._connection() as conn:
            return self._migration_owed(conn, tuple(_held()))

    @staticmethod
    def _fingerprint_batch(conn: sqlite3.Connection, batch: int) -> int:
        """Give up to ``batch`` legacy rows their ``key_ref``, on ``conn``, in the
        caller's transaction. Returns how many it fingerprinted."""
        conn.create_function("foxy_key_ref", 2, key_ref)
        return conn.execute(
            "UPDATE spool_events SET key_ref = foxy_key_ref(endpoint, api_key) "
            f"WHERE rowid IN (SELECT rowid FROM spool_events WHERE {_UNFINGERPRINTED} "
            "LIMIT ?)", (batch,)).rowcount

    def fingerprint_all(self, batch: int = MIGRATE_BATCH) -> int:
        """Fingerprint EVERY legacy row, and blank NONE. For an operator's command.

        iris-b1b B3 · the per-open migration does a batch per open on purpose
        (an open can be the customer's thread), so a command that counts the
        spool — ``foxy spool status``, ``drain``, ``rekey`` — must first finish
        the job, or its counts move under the operator. Rework G3 moved that
        loop here, next to the one definition of what is left to do
        (``_UNFINGERPRINTED``), instead of a CLI reaching into private helpers.

        ⚠ IT NEVER BLANKS (rework G1). Blanking a row's key is right only for a
        process that can deliver that row, and an operator's "look" command
        delivers nothing — while a 1.17 process still sharing the spool sends
        every blanked row with an empty bearer. Blanking stays in the per-open
        migration of a process that holds the key.

        ENDS BY CONSTRUCTION: batch after batch, each its own short write
        transaction so an application sharing the spool keeps getting the lock,
        until a batch fingerprints nothing. Returns how many rows it
        fingerprinted."""
        total = 0
        while True:
            with self._connection() as conn:
                conn.execute("BEGIN IMMEDIATE")
                done = self._fingerprint_batch(conn, batch)
            if done == 0:
                return total
            total += done

    def _meta(self) -> dict[str, str]:
        with self._connection() as conn:
            return _read_meta(conn)

    def _set_meta(self, **values: Any) -> None:
        with self._connection() as conn:
            conn.executemany(
                "INSERT INTO spool_meta(name, value) VALUES (?, ?) "
                "ON CONFLICT(name) DO UPDATE SET value = excluded.value",
                [(name, str(value)) for name, value in values.items()])

    def compaction_state(self) -> dict[str, Any]:
        """Does freed space in this file still hold blanked plaintext keys?"""
        return _compaction_view(self._meta())

    def _claim_compaction(self, force: bool) -> tuple[str, int]:
        """Decide AND record an attempt in one write transaction.

        #412 gate item 8 · two processes sharing a file both read "due", both
        compacted, and the loser's error — written after the winner's clear —
        outlived it. Under ``BEGIN IMMEDIATE`` the read, the rate-limit check
        and the stamp are one step, so within a window exactly one process
        attempts; ``force`` (the CLI) can still overlap one, which is what the
        generation on the error is for.

        iris-b1b B6 · BUT ONLY WHEN THERE IS SOMETHING TO CLAIM. The lock was
        taken on every check, clean or not, and the delivery thread checks each
        path once a minute — putting back the write lock on an idle spool that
        ``due()`` avoids on purpose (a clean spool's check waited on another
        connection's lock, reproduced at ``d094286``). So a plain read decides
        "clean" and "deferred", which need no lock; only a claim that may go
        ahead takes ``BEGIN IMMEDIATE``, and it RE-READS under the lock, which
        is the part the item-8 race fix depends on."""
        now = time.time()
        view = self.compaction_state()          # a plain read: no write lock
        # 🔴 iris-b1b rework 5 · U1 · `force` REBUILDS WHETHER OR NOT A DEBT IS
        # RECORDED. It is the operator asking (`foxy spool compact`, and the
        # compaction `rekey` and `drain` run before they exit), and "clean" is
        # only as good as the bookkeeping — which is exactly what failed for an
        # upgraded spool: `foxy spool compact` answered "clean" and exited 0
        # over 56 copies of the key, at 64b932d. The delivery thread's
        # unforced path stays debt-driven.
        if not view["pending"] and not force:
            return "clean", 0
        if not force and now - view["attempted_at"] < COMPACT_RETRY_SECONDS:
            return "deferred", 0
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            view = _compaction_view(_read_meta(conn))
            if not view["pending"] and not force:
                return "clean", 0
            if not force and now - view["attempted_at"] < COMPACT_RETRY_SECONDS:
                return "deferred", 0
            # 🔴 iris-b1c item 3 · A FORCED ATTEMPT DOES NOT STAMP THE SHARED
            # CLOCK HERE. The clock is the file's, honoured by every process
            # sharing it, and the operator's `foxy spool compact` ending busy or
            # failed used to make the application's own compaction wait an hour
            # for a rebuild that never happened. A forced attempt stamps it only
            # once it has COMPLETED (`compact_if_pending`); the delivery thread's
            # unforced one still stamps at the claim — success or failure — which
            # is what keeps a failing file from being VACUUMed every minute.
            if not force:
                conn.execute(
                    "INSERT INTO spool_meta(name, value) VALUES ('compaction_attempted_at', ?) "
                    "ON CONFLICT(name) DO UPDATE SET value = excluded.value", (str(now),))
            return "go", view["generation"]

    def compact_if_pending(self, force: bool = False, on_connection=None,
                           abort=None) -> str:
        """VACUUM the file if blanking has left plaintext in freed pages.

        ⚠ BLANKING A VALUE DOES NOT ERASE ITS BYTES, AND NEITHER DOES
        ``secure_delete`` ON ITS OWN. Measured on a 40-row 1.17.0 spool: after
        the UPDATE with ``secure_delete`` on and a TRUNCATE checkpoint, 26 copies
        of the key were still in the file, all on one page the rewrite had moved
        the rows off — a freed page SQLite never writes again in WAL mode. A
        ``VACUUM`` rebuilds the file from the live rows and leaves no freed page.

        #412 gate — what this answers, item by item:

          * WHEN: pending means ``scrub_generation > compacted_generation``, a
            PERSISTED MARKER, not a probe of the data. The generation is read
            before the VACUUM and recorded after it, so blanking that lands
            during or after the rebuild leaves the file pending again rather
            than being marked done by a rebuild that preceded it.
          * HOW OFTEN: at most once per ``COMPACT_RETRY_SECONDS`` per file,
            success or failure, recorded in the file so every process sharing
            it honours the same clock. A FORCED attempt stamps that clock only
            when it completes (iris-b1c item 3). A pre-1.18.0 writer under a held key
            keeps producing plaintext rows to blank; that makes a compaction
            due at most hourly, never once per open.
          * WHERE: never on open. The dispatcher's delivery thread calls this
            (``AsyncDispatcher._compact``); ``foxy spool compact`` forces it.
            ⚠ It still takes the write lock for its whole run, so an enqueue on
            the customer's thread WAITS for it. Measured at the 100 000-row cap:
            the VACUUM took 1.47-1.61 s and an enqueue begun 0.2 s into it
            waited 0.87-0.97 s — which is why it is rate-limited at all.
          * FAILURE: any ``sqlite3.Error`` — or a kill between the blanking
            commit and this — leaves the generation ahead, so it is retried on
            the next due pass, and ``stats()``/``foxy doctor`` report the file
            as still holding old key material, with the error, until it is done.

          * ⚠ SMALL FILES TOO. MAIN could not reproduce the 26-copy case
            synthetically either (0 copies at 40 and at 100 000 rows in both of
            our probes), so WHY it happened is unexplained. Do not "optimise"
            this away for small files on the theory that VACUUM is only for big
            ones: the one measured leak was a small file.
          * EXIT: ``on_connection`` hands the connection to the caller while
            the VACUUM runs, so ``AsyncDispatcher.flush`` can ``interrupt()`` it
            rather than let the at-exit drain wait out the busy timeout behind
            it. An interrupted attempt is not an error and is not rate-limited:
            it is simply owed again, due at once.
          * ⚠ iris-b1b B5 · AND BEFORE IT IS PUBLISHED. The caller checks for
            shutdown, then this claims (which can wait on a lock), connects,
            and only then publishes the connection — a shutdown signalled in
            that window found nothing to interrupt, and an ``interrupt()`` sent
            before a statement starts is a no-op, so the VACUUM ran after all.
            ``abort`` closes the window from this side: it is asked once the
            connection is published, before the VACUUM is issued, and then
            every ``ABORT_CHECK_EVERY`` VM instructions by a progress handler,
            so a shutdown from here on stops the rebuild within that many
            instructions — or, for a rebuild too small to reach its first check
            (0 calls at 50 rows, measured), lets it finish, in milliseconds.
            (Rework G9: this used to promise the first without the second.) The
            interrupt stays as the second way to stop one already running.

          * ⚠ iris-b1b B4 · A BUSY CHECKPOINT IS NOT A COMPACTION. The VACUUM
            writes the rebuilt pages to the WAL; only the checkpoint puts them
            in the main file, and a reader holding a snapshot stops it. The
            checkpoint's row, ``(busy, log, checkpointed)``, used to be thrown
            away: measured at ``d094286``, a held reader made this wait out the
            30 s busy timeout, return ``"compacted"`` and clear the debt with
            the key still in the file. The row is read now — anything but a
            complete checkpoint is ``"busy"``, recorded against its generation
            and still owed — and the checkpoint waits at most
            ``COMPACT_CHECKPOINT_WAIT_MS``.

        Returns "clean", "deferred", "compacted", "busy", "interrupted" or
        "failed".
        """
        verdict, generation = self._claim_compaction(force)
        if verdict != "go":
            return verdict
        conn = self._connect()
        if on_connection is not None:
            on_connection(conn)
        if abort is not None:
            conn.set_progress_handler(lambda: 1 if abort() else 0, ABORT_CHECK_EVERY)
        try:
            if abort is not None and abort():
                return self._compaction_interrupted()
            conn.execute("VACUUM")
            conn.execute(f"PRAGMA busy_timeout = {int(COMPACT_CHECKPOINT_WAIT_MS)}")
            busy, log_frames, copied = conn.execute(
                "PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
        except sqlite3.Error as exc:
            if "interrupt" in str(exc).lower():
                return self._compaction_interrupted()
            self._record_compaction_failure(
                generation, f"{type(exc).__name__}: {exc}"[:300])
            return "failed"
        finally:
            if on_connection is not None:
                on_connection(None)
            conn.close()
        if busy or log_frames != copied:
            # iris-b1b rework G4 · TWO DIFFERENT "BUSY"s, and the reason must say
            # which. Still owed either way — but "not yet on disk" was recorded
            # for a checkpoint that HAD copied every page (a reader opened after
            # the VACUUM answers (1, N, N)): the main file was rebuilt and held
            # no key; only the WAL could not be reset.
            if log_frames == copied:
                why = (f"the closing checkpoint copied every page into the main file "
                       f"({copied} of {log_frames} WAL frames) but could not reset the WAL "
                       f"while another connection was reading it, so the WAL may still "
                       f"hold old pages")
            else:
                why = (f"the closing checkpoint could not finish ({copied} of {log_frames} "
                       f"WAL frames copied): another connection held the spool open, so "
                       f"the rebuilt file is not yet the one on disk")
            self._record_compaction_failure(generation, why)
            return "busy"
        with self._connection() as done:
            # MAX, never a plain write: a slower concurrent attempt that read
            # an older generation must not move the marker backwards.
            done.execute(
                "INSERT INTO spool_meta(name, value) VALUES ('compacted_generation', ?) "
                "ON CONFLICT(name) DO UPDATE SET value = "
                "CAST(MAX(CAST(value AS INTEGER), CAST(excluded.value AS INTEGER)) AS TEXT)",
                (str(generation),))
            if force:
                # iris-b1c item 3 · the forced attempt's stamp, now that it
                # COMPLETED (see `_claim_compaction`).
                done.execute(
                    "INSERT INTO spool_meta(name, value) VALUES ('compaction_attempted_at', ?) "
                    "ON CONFLICT(name) DO UPDATE SET value = excluded.value",
                    (str(time.time()),))
        return "compacted"

    def _compaction_interrupted(self) -> str:
        """Stopped for shutdown: not an error, not rate-limited — owed again
        and due at once."""
        try:
            self._set_meta(compaction_attempted_at=0)
        except sqlite3.Error:
            pass
        return "interrupted"

    def _record_compaction_failure(self, generation: int, reason: str) -> None:
        """Record an attempt that did not compact, against the debt it was for
        (#412 gate item 8), and say so once in the log."""
        try:
            self._set_meta(compaction_error=reason,
                           compaction_error_generation=generation)
        except sqlite3.Error:
            pass
        log.warning(
            "foxy-audit: the spool at %s no longer holds API keys in its "
            "rows, but could not be compacted (%s), so freed pages may "
            "still carry old plaintext keys. It is retried within %d s; "
            "rotate the key if this file has been copied anywhere.",
            self.path, reason, int(COMPACT_RETRY_SECONDS))

    def get_or_create_client_id(self, endpoint: str, api_key: str) -> str:
        """Return a stable local identity without storing the key in identity state."""
        identity_key = hashlib.sha256(
            f"{endpoint}\0{api_key}".encode("utf-8")
        ).hexdigest()
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT client_id FROM spool_identity WHERE identity_key = ?",
                (identity_key,),
            ).fetchone()
            if row:
                return str(row["client_id"])
            client_id = uuid.uuid4().hex
            conn.execute(
                "INSERT INTO spool_identity(identity_key, client_id) VALUES (?, ?)",
                (identity_key, client_id),
            )
            return client_id

    def enqueue(self, endpoint: str, api_key: str, payload: dict[str, Any]) -> dict[str, Any]:
        event_id = str(payload["event_id"])
        client_id = str(payload["client_id"])
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                "SELECT payload FROM spool_events WHERE event_id = ?", (event_id,)
            ).fetchone()
            if existing:
                return json.loads(existing["payload"])
            # ⚠ THE CAP IS CHECKED AFTER THE IDEMPOTENCY LOOKUP, DELIBERATELY.
            # `submit` re-enqueues on every call and the branch above is what
            # makes that a replay rather than a duplicate; checking the cap
            # first would make a full spool start raising about events it is
            # already holding, which is neither true nor useful.
            #
            # COUNT(*) rather than a cheaper approximation: SQLite answers it
            # from the smallest index (`ix_spool_due`), which is ~1.6 MB at the
            # cap and sits in the page cache, so it costs well under the
            # millisecond next to the model call this event describes. An
            # approximation that let the spool drift past its bound would make
            # the bound a suggestion.
            # #412 gate · THE CAP IS PER `(endpoint, api_key)` PAIR. Counted
            # over the whole file, rows stranded under a rotated key or a
            # re-pointed endpoint — kept, never sent by this process — filled
            # the cap for good, and every new event became SpoolFull and, under
            # `audit_required`, an AuditRequiredError forever. Per pair, a
            # stranded backlog can only bound itself: nothing new is ever
            # enqueued under a pair nobody holds. The file as a whole is
            # bounded at FILE_CEILING_FACTOR x the cap, whoever wrote the rows.
            ref = key_ref(endpoint, api_key)
            if self.max_rows > 0:
                rows = int(conn.execute(
                    "SELECT COUNT(*) FROM spool_events WHERE key_ref = ?",
                    (ref,)).fetchone()[0])
                if rows >= self.max_rows:
                    raise SpoolFull(self.path, rows, self.max_rows)
                total = int(conn.execute(
                    "SELECT COUNT(*) FROM spool_events").fetchone()[0])
                if total >= self.file_max_rows:
                    raise SpoolFull(self.path, total, self.file_max_rows, scope="file")
            state = conn.execute(
                "SELECT next_seq FROM spool_client_state WHERE client_id = ?",
                (client_id,),
            ).fetchone()
            client_seq = int(state["next_seq"]) if state else 1
            conn.execute(
                "INSERT INTO spool_client_state(client_id, next_seq) VALUES (?, ?) "
                "ON CONFLICT(client_id) DO UPDATE SET next_seq = excluded.next_seq",
                (client_id, client_seq + 1),
            )
            enriched = {**payload, "client_seq": client_seq}
            # L56 (A4) · READ AND ZEROED IN THE TRANSACTION THAT WRITES THIS RECORD, so a count is reported once:
            # by this record, and by its resends, which replay the stored payload above. A stopped record took no
            # client_seq (A5), so the pair around it stays consecutive.
            held = conn.execute("SELECT value FROM spool_meta WHERE name = ?",
                                (EGRESS_STOPPED_PREFIX + client_id,)).fetchone()
            if held is not None:
                conn.execute("DELETE FROM spool_meta WHERE name = ?", (EGRESS_STOPPED_PREFIX + client_id,))
                try:
                    count = int(held["value"])
                except (TypeError, ValueError):
                    count = 0
                if count > 0:
                    enriched["event_metadata"] = {**(enriched.get("event_metadata") or {}),
                                                  "egress_stopped": min(count, EGRESS_STOPPED_MAX)}
            # #412 · the key is HELD in memory and FINGERPRINTED on the row;
            # `api_key` is written empty.
            conn.execute(
                "INSERT INTO spool_events(event_id, endpoint, api_key, key_ref, "
                "client_id, client_seq, payload, enqueued_at) "
                "VALUES (?, ?, '', ?, ?, ?, ?, ?)",
                (event_id, endpoint, _hold(ref, api_key), client_id,
                 client_seq,
                 json.dumps(enriched, separators=(",", ":"), sort_keys=True),
                 time.time()),
            )
            return enriched

    def add_egress_stop(self, client_id: str) -> None:
        """L56 · one record the egress check stopped, counted for ``client_id``'s next record (:meth:`enqueue`).
        Nothing of the record is written: no row, no sequence number, no text."""
        with self._connection() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(_ADD_EGRESS_STOP, (EGRESS_STOPPED_PREFIX + str(client_id),))

    def due(self, limit: int = 50, ignore_lease: bool = False,
            holder: str = "") -> list[dict[str, Any]]:
        """Rows ready to send, RESERVED for this caller for ``lease`` seconds.

        #412 · ONLY ROWS WHOSE KEY THIS PROCESS HOLDS, each returned as a dict
        with ``api_key`` filled in from memory. Filtered in SQL rather than
        after the fact: a row this process cannot send must not take a slot in
        the ``LIMIT``, or a spool whose oldest rows belong to another key would
        starve every deliverable row behind them.

        ⚠ TWO FLUSHERS ON ONE SPOOL IS THE ORDINARY CASE, NOT AN EXOTIC ONE,
        and this was a plain read. Three separate paths flush concurrently:
        ``submit(wait=True)`` drives ``_flush_spool`` on the CALLER's thread
        while the dispatcher runs its own; ``flush()`` at exit joins with a
        two-second timeout and then drains for five more beside a worker that
        may still be alive; and a wedged thread is deliberately never joined, so
        its replacement flushes the same file.

        Nothing was ever lost — the backend deduplicates on ``event_id`` — but
        the loser of that race got back a rejection about an id already used,
        and ``spool.retry`` wrote it into ``last_error``, which is the line
        ``foxy doctor`` shows an operator as THE reason delivery is failing. A
        race we caused manufactured the error message we then displayed.

        The reservation lapses rather than being released: ``ack`` deletes the
        row, ``retry`` clears it along with writing the real backoff, and a
        process that dies mid-flight simply lets it expire. That last property
        is why this is a lease and not a lock — nothing has to be cleaned up
        after a crash.

        🔴 ``leased_until`` IS ITS OWN COLUMN, AND THE FIRST VERSION REUSED
        ``next_attempt_at`` INSTEAD — "no schema change, no new state to
        reconcile", which was true and was not the point. That column already
        meant "do not send before", and a lease means "somebody else is sending
        this right now". The two are opposite questions AT EXIT: a retry
        backoff must be respected, because honouring it is what makes the
        at-exit drain stop against a dead backend instead of hammering it
        through the whole budget; a lease must be IGNORED, because the only
        holder that could still deliver is a worker this process is about to
        kill.

        Fused into one column they cannot be told apart, and ``flush`` got the
        answer that loses evidence: every due row leased by a worker still
        inside a ten-second POST, a two-second join that cannot outlast it, and
        a drain that therefore attempted NOTHING and returned. Measured: five
        rows, a healthy backend, ``flush()`` POSTed 0 and left all five
        pending — the at-exit drain failing in exactly the scenario it exists
        for. Before the lease it re-POSTed and the backend deduplicated on
        ``event_id``, which is why ``ignore_lease`` restores that and nothing
        more.

        Every heuristic that keeps the columns fused is an approximation, and
        both directions cost something real: a time window ("ignore
        reservations under 30 s") also re-sends rows whose retry backoff is
        short, so the drain spins against a dead backend for the whole budget;
        ``attempts == 0`` is exact but only for rows that have never failed,
        silently leaving every retried row behind. A second column is the only
        answer that is right in both directions.

        An upgrade needs no migration beyond the ALTER: a row leased under the
        old scheme carries its push in ``next_attempt_at`` and simply reads as
        backed-off until it lapses, at most ``DEFAULT_LEASE_SECONDS`` later.
        """
        lease = DEFAULT_LEASE_SECONDS   # #335 · the one lease there is; the
        #                                 parameter nobody passed is gone
        now = time.time()
        # ``ignore_lease`` DROPS THE LEASE AND NOTHING ELSE. ``next_attempt_at``
        # is still honoured, so a row genuinely backing off after a failure is
        # still not returned — that is what bounds the at-exit drain.
        held = _held()
        if not held:
            return []
        where = ("next_attempt_at <= ?" if ignore_lease
                 else "next_attempt_at <= ? AND leased_until <= ?")
        where += f" AND key_ref IN ({','.join('?' * len(held))})"
        args = ((now,) if ignore_lease else (now, now)) + tuple(held)
        with self._connection() as conn:
            # A CHEAP READ FIRST. Claiming needs a write transaction, and an
            # idle spool must not take a write lock once per flush interval per
            # path just to discover it has nothing to do — that is contention
            # manufactured out of nothing, on the very file whose 30-second busy
            # timeout the wedge detector exists to survive.
            if conn.execute(
                    f"SELECT 1 FROM spool_events WHERE {where} LIMIT 1",
                    args).fetchone() is None:
                return []
            # The authoritative read is this one, inside the write transaction.
            # Anything another flusher claimed in between is no longer due.
            conn.execute("BEGIN IMMEDIATE")
            rows = conn.execute(
                f"SELECT * FROM spool_events WHERE {where} "
                f"ORDER BY rowid LIMIT ?",
                args + (limit,),
            ).fetchall()
            if rows and lease > 0:
                conn.executemany(
                    "UPDATE spool_events SET leased_until = ?, leased_by = ? "
                    "WHERE event_id = ?",
                    [(now + lease, holder, row["event_id"]) for row in rows])
            return [{**dict(row), "api_key": held[row["key_ref"]]} for row in rows]

    def extend_lease(self, rows: list[sqlite3.Row], holder: str) -> None:
        """Push the lease on ``rows`` out by one more lease period, for ``holder``.

        #337 · one ``_flush_path`` pass can issue ``1 + len(batch) + 3`` POSTs
        (a 422 naming retired ids, then the degrade ladder) under ONE lease, and
        the thirty-second lease was shorter than that worst case: ``leased()``
        flipped False mid-pass for a row that was in flight, and a second
        flusher could re-claim it. Refreshed between POSTs by the holder — and
        ONLY by the holder, which is what the ``leased_by`` predicate is for: a
        superseded thread cannot extend a lease it has lost.
        """
        if not rows:
            return
        until = time.time() + DEFAULT_LEASE_SECONDS
        with self._connection() as conn:
            conn.executemany(
                "UPDATE spool_events SET leased_until = ? "
                "WHERE event_id = ? AND leased_by = ?",
                [(until, row["event_id"], holder) for row in rows])

    def ack(self, rows: list[sqlite3.Row], response: dict[str, Any]) -> None:
        if not rows:
            return
        with self._connection() as conn:
            for row in rows:
                conn.execute(
                    "INSERT OR REPLACE INTO spool_receipts(event_id, receipt, received_at) "
                    "VALUES (?, ?, ?)",
                    (row["event_id"], json.dumps(response, sort_keys=True), time.time()),
                )
                conn.execute("DELETE FROM spool_events WHERE event_id = ?", (row["event_id"],))
            # PRUNED HERE, in the transaction that just wrote a receipt, rather
            # than on a timer or a background sweep. Delivery is the only thing
            # that creates receipts, so it is also the only thing that needs to
            # tidy them, and there is no schedule to get wrong and no extra
            # state to keep. After the first pass this is an empty range scan on
            # ix_spool_receipts_age, which is why it can afford to be
            # unconditional.
            if self.receipt_ttl > 0:
                conn.execute("DELETE FROM spool_receipts WHERE received_at < ?",
                             (time.time() - self.receipt_ttl,))

    def stats(self, configured: tuple = ()) -> dict[str, Any]:
        """A local, read-only picture of this spool file. Never goes on the wire.

        ``configured`` — fingerprints (``key_ref``) a READOUT should count as
        this process's own, beside the keys it actually holds. iris-b1b rework
        2 · C1: ``foxy doctor`` used to HOLD the configured key so its rows would
        not read as "awaiting a key" — and holding it let the open's migration
        blank them. A readout passes the fingerprint instead and holds nothing.

        ``oldest_pending_age`` is ``None`` rather than 0 when it cannot be known
        — an empty spool, or rows written by a version older than the
        ``enqueued_at`` column. Reporting "0 seconds old" for a row whose age is
        unknown would say the backlog is fresh when it may be a month deep,
        which is the failure this readout exists to make impossible.

        ⚠ ``unknown_age`` IS THE OTHER HALF OF THAT, AND IT IS NOT OPTIONAL.
        Without it a caller sees ``pending: 5, oldest_pending_age: None`` and
        has no way to tell "five rows, none datable" from "nothing is old" —
        so the honest ``None`` above ended up producing exactly the false
        reassurance it was written to prevent, one layer up.
        """
        now = time.time()
        with self._connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS pending, "
                "       MIN(NULLIF(enqueued_at, 0)) AS oldest, "
                # ⚠ COUNTED, NOT JUST EXCLUDED. `NULLIF` above drops rows with
                # no enqueue time from the age aggregate — correct, since 0 is
                # "unknown" rather than 1970 — but dropping them from the count
                # too is how a spool made ENTIRELY of pre-1.15.0 rows reported
                # no oldest age at all, and therefore no problem at all.
                "       SUM(CASE WHEN COALESCE(enqueued_at, 0) = 0 "
                "                THEN 1 ELSE 0 END) AS unknown_age, "
                "       MAX(attempts) AS attempts, "
                # "due" MEANS "another flusher would pick this up now", so it
                # asks both halves — a row reserved by a live flusher is not
                # work anybody else should take. Same predicate as `due()`.
                "       SUM(CASE WHEN next_attempt_at <= ? AND leased_until <= ? "
                "                THEN 1 ELSE 0 END) AS due "
                "FROM spool_events",
                (now, now),
            ).fetchone()
            receipts = int(conn.execute(
                "SELECT COUNT(*) FROM spool_receipts").fetchone()[0])
            # #412 · rows this process could not send: enqueued under an
            # `(endpoint, api_key)` pair it is not configured with. Kept, not
            # lost — see `key_ref` — but they will not move until a process
            # holding that pair runs, and an operator needs to know that.
            held = tuple(dict.fromkeys([*_held(), *configured]))
            marks = ",".join("?" * len(held))
            awaiting_key = int(conn.execute(
                "SELECT COUNT(*) FROM spool_events WHERE key_ref != '' AND "
                f"key_ref NOT IN ({marks})", held).fetchone()[0])
            # Written by a pre-1.18.0 process and not fingerprinted yet —
            # `_migrate_keys` reaches them a batch per open.
            unmigrated = int(conn.execute(
                f"SELECT COUNT(*) FROM spool_events WHERE {_UNFINGERPRINTED}").fetchone()[0])
            # iris-b1c item 14 · rows no process can deliver, ever.
            unfingerprintable = int(conn.execute(
                f"SELECT COUNT(*) FROM spool_events WHERE {_UNFINGERPRINTABLE}").fetchone()[0])
            fullest = int(conn.execute(
                "SELECT COALESCE(MAX(n), 0) FROM (SELECT COUNT(*) AS n FROM "
                f"spool_events WHERE key_ref IN ({marks}) GROUP BY key_ref)",
                held).fetchone()[0])
            meta = _read_meta(conn)
            # The most-attempted row's error, not the most recent one: nothing
            # records WHEN an error happened, and the row that has failed most
            # is the one whose reason an operator needs. Already bounded to 500
            # characters by `retry`.
            failing = conn.execute(
                "SELECT last_error FROM spool_events WHERE last_error IS NOT NULL "
                "ORDER BY attempts DESC LIMIT 1").fetchone()
        oldest = row["oldest"]
        return {
            "path": self.path,
            "pending": int(row["pending"] or 0),
            "due": int(row["due"] or 0),
            "oldest_pending_age": (now - float(oldest)) if oldest else None,
            "unknown_age": int(row["unknown_age"] or 0),
            "max_attempts": int(row["attempts"] or 0),
            "last_error": failing["last_error"] if failing else None,
            "receipts": receipts,
            "awaiting_key": awaiting_key,
            "unmigrated": unmigrated,
            "unfingerprintable": unfingerprintable,
            # #412 gate · freed pages may still hold keys blanked from rows.
            "compaction_pending": _compaction_view(meta)["pending"],
            "compaction_error": _compaction_view(meta)["error"],
            "max_rows": self.max_rows,
            "file_max_rows": self.file_max_rows,
            # L58 (A1.8) · the most rows any pair this readout counts as its own
            # holds: what `full` below compares with `max_rows`, given to `foxy
            # inspect` so its 80% line reads the same count. Local, never sent.
            "fullest": fullest,
            # The file's ceiling — reached by stranded pairs as well as live
            # ones, so this is the figure that says the file itself is bounded.
            "file_full": bool(self.max_rows > 0
                              and int(row["pending"] or 0) >= self.file_max_rows),
            # Full means THIS process's next event would be refused: a pair it
            # holds is at its cap, or the file is at its ceiling.
            "full": bool(self.max_rows > 0 and (
                fullest >= self.max_rows
                or int(row["pending"] or 0) >= self.file_max_rows)),
        }

    def release(self, rows: list[sqlite3.Row], holder: str) -> None:
        """Give back leases ``holder`` took and never used.

        #337 · a pass leases every due row up front and then POSTs one group at
        a time; when its deadline fires between groups the rows it never reached
        stayed leased under its holder for a full lease period — and a waiter
        in the same process, seeing "held by a live caller", extended to that
        expiry with nothing in flight (measured: 30.0 s, against ~1.6 s). Only
        the holder's own leases are released, and nothing else on the row
        moves: no attempt is counted and no backoff is written, because
        nothing was tried.
        """
        if not rows:
            return
        with self._connection() as conn:
            conn.executemany(
                "UPDATE spool_events SET leased_until = 0, leased_by = '' "
                "WHERE event_id = ? AND leased_by = ?",
                [(row["event_id"], holder) for row in rows])

    def retry(self, rows: list[sqlite3.Row], error: str) -> None:
        if not rows:
            return
        with self._connection() as conn:
            for row in rows:
                attempts = int(row["attempts"]) + 1
                delay = retry_delay(attempts)
                # ⚠ THE LEASE IS CLEARED HERE, AND FORGETTING IT WOULD BE A
                # SILENT STALL. The attempt this row was reserved for is over,
                # and the backoff below is now the only thing that should hold
                # it: an early backoff is 1-2 seconds against a 30-second
                # lease, so a leftover reservation would out-wait the retry it
                # was meant to precede — the row sitting idle for half a minute
                # while `stats` reported it not due, on a spool nobody was
                # touching. Under the old fused column this was free, because
                # writing the backoff overwrote the reservation.
                conn.execute(
                    "UPDATE spool_events SET attempts = ?, next_attempt_at = ?, "
                    "leased_until = 0, leased_by = '', last_error = ? WHERE event_id = ?",
                    (attempts, time.time() + delay, error[:500], row["event_id"]),
                )

    def has(self, event_id: str) -> bool:
        with self._connection() as conn:
            return conn.execute(
                "SELECT 1 FROM spool_events WHERE event_id = ?", (event_id,)
            ).fetchone() is not None

    def leased(self, event_id: str) -> bool:
        """Is this row RESERVED BY A FLUSHER RIGHT NOW — i.e. on the wire?

        The narrow question ``has()`` cannot answer, and the difference is the
        whole of #333. A pending row sits in one of two states that look
        identical from outside and mean opposite things to somebody waiting on
        it:

          * ``leased_until`` in the future — a flusher claimed it and is inside
            a POST. Somebody IS delivering it, so waiting longer can succeed.
          * ``leased_until`` lapsed or 0 — nobody holds it, and ``retry``
            clears it along with writing the backoff. Waiting longer cannot
            help: nothing is in flight, and the row is deliberately not due.

        ``submit(wait=True)`` reads this to tell those apart. It must NOT be
        answered from ``next_attempt_at``: a backed-off row is precisely the one
        a caller should STOP waiting for, and that these two are separate
        columns is the finding ``due()``'s docstring records at length.

        False for a row that no longer exists — ``ack`` deletes it, and by then
        the receipt is the answer.
        """
        with self._connection() as conn:
            return conn.execute(
                "SELECT 1 FROM spool_events WHERE event_id = ? AND leased_until > ?",
                (event_id, time.time()),
            ).fetchone() is not None

    def lease_of(self, event_id: str) -> tuple[float, str] | None:
        """``(seconds remaining, holder)`` for a LIVE lease on the row, else None.

        #337 · the two facts ``submit(wait=True)`` needs that :meth:`leased`
        cannot give: how long the reservation has to run — the lease's own
        expiry is what bounds the wait past the caller's budget — and WHO holds
        it, so the waiter can ask whether that holder is alive rather than
        whether this dispatcher's current thread is. Seconds rather than a wall
        clock instant, so the caller can put it on its own monotonic seam and an
        NTP step during the wait moves nothing.
        """
        with self._connection() as conn:
            row = conn.execute(
                "SELECT leased_until, leased_by FROM spool_events "
                "WHERE event_id = ? AND leased_until > ?",
                (event_id, time.time()),
            ).fetchone()
        if row is None:
            return None
        return (max(0.0, float(row["leased_until"]) - time.time()), str(row["leased_by"]))

    def groups(self) -> list[dict[str, Any]]:
        """Pending rows per ``(endpoint, key_ref)`` — ``foxy spool status``.

        The fingerprint, never a key. ``held`` says whether THIS process can
        deliver the group."""
        held = _held()
        with self._connection() as conn:
            rows = conn.execute(
                "SELECT endpoint, key_ref, COUNT(*) AS n, "
                "MIN(NULLIF(enqueued_at, 0)) AS oldest, MAX(attempts) AS attempts, "
                "SUM(CASE WHEN api_key != '' THEN 1 ELSE 0 END) AS plaintext, "
                f"SUM(CASE WHEN {_UNFINGERPRINTABLE} THEN 1 ELSE 0 END) AS orphans "
                "FROM spool_events GROUP BY endpoint, key_ref ORDER BY n DESC"
            ).fetchall()
        return [{"endpoint": r["endpoint"], "key_ref": r["key_ref"],
                 "rows": int(r["n"]), "oldest_enqueued_at": r["oldest"],
                 "max_attempts": int(r["attempts"] or 0),
                 "plaintext_rows": int(r["plaintext"] or 0),
                 "unfingerprintable": int(r["orphans"] or 0),
                 "held": r["key_ref"] in held} for r in rows]

    def pair_rows(self, ref: str) -> int:
        with self._connection() as conn:
            return int(conn.execute(
                "SELECT COUNT(*) FROM spool_events WHERE key_ref = ?", (ref,)).fetchone()[0])

    def next_attempt(self, ref: str) -> float | None:
        """When the pair ``ref``'s soonest row is due (wall clock), or ``None``
        when it has no row. iris-b1c item 5 · what ``foxy spool drain`` waits
        for between attempts, rather than stopping at the first backoff."""
        with self._connection() as conn:
            soonest = conn.execute(
                "SELECT MIN(next_attempt_at) FROM spool_events WHERE key_ref = ?",
                (ref,)).fetchone()[0]
        return None if soonest is None else float(soonest)

    def retry_now(self, ref: str) -> int:
        """Make the rows of the pair ``ref`` due now — ``foxy spool drain``.

        🔴 iris-b1b rework 4 · F3 · ``flush()`` honours each row's
        ``next_attempt_at`` and stops on a pass that attempts nothing, so drain
        sent nothing for rows in retry backoff: five rows whose last attempt had
        failed got 0 POSTs and "delivered 0 of 5", at d516012. ONE COLUMN OF
        ONE PAIR: another pair keeps its backoff, and nothing is written to a
        lease, the attempt count or ``last_error``. Returns the rows reset."""
        with self._connection() as conn:
            return conn.execute(
                "UPDATE spool_events SET next_attempt_at = 0 "
                "WHERE key_ref = ? AND next_attempt_at > 0", (ref,)).rowcount

    def rekey(self, from_ref: str, to_endpoint: str, to_key: str,
              expected: int | None = None) -> int:
        """Move every row enqueued under the pair ``from_ref`` to a new pair.

        The operator's way out for a backlog stranded by a key rotation or an
        endpoint change — ``foxy spool rekey``. ⚠ It re-files those events
        under the NEW key, so it is only right when both keys belong to the SAME
        organisation; the CLI makes the operator say so. Nothing is deleted and
        no row is re-sequenced (``client_id`` and ``client_seq`` travel in the
        payload, and the backend scopes them per org). Backoff is reset so the
        rows go on the next pass; the new pair is held from now on."""
        to_ref = hold_key(to_endpoint, to_key)
        with self._connection() as conn:
            # #412 gate item 7 · the same zeroing the migration uses: rows
            # moved here may still carry an old key in plaintext.
            conn.execute("PRAGMA secure_delete=ON")
            conn.execute("BEGIN IMMEDIATE")
            now_rows = int(conn.execute(
                "SELECT COUNT(*) FROM spool_events WHERE key_ref = ?",
                (from_ref,)).fetchone()[0])
            # #412 gate item 5 · the operator confirmed a COUNT. If the pair
            # holds a different number now, what they confirmed is not what
            # would move — refuse, and move nothing.
            if expected is not None and now_rows != expected:
                raise ValueError(
                    f"{now_rows} row(s) are under that key now, not the "
                    f"{expected} confirmed; nothing was moved. Run it "
                    f"again to see the current plan")
            # 🔴 iris-b1b rework 2 · C8 · NEVER OVER THE LIVE KEY'S CAP. The
            # move lands on the live pair, and the cap counts per pair: 1 live
            # row + 4 moved against a cap of 4 left it at 5, and every new
            # event from the application was refused (SpoolFull, scope "pair")
            # until the moved backlog drained — reproduced at 7fde74b. The CLI
            # refuses such a plan; this re-checks under the move's own write
            # lock, because live traffic can fill the gap between the plan and
            # the confirm. A cap of 0 is no cap.
            if self.max_rows > 0 and from_ref != to_ref:
                live = int(conn.execute(
                    "SELECT COUNT(*) FROM spool_events WHERE key_ref = ?",
                    (to_ref,)).fetchone()[0])
                # 🔴 iris-b1b rework 4 · F1 · AT THE CAP IS FULL. `enqueue`
                # refuses at rows >= max_rows, so a move that fills the pair
                # exactly leaves the application no room for its next event:
                # cap 4, live 0, 4 moved — 4/4, and that event was refused, at
                # d516012. C8 refused only a move that went over the cap.
                if live + now_rows >= self.max_rows:
                    raise ValueError(
                        f"the configured key holds {live} row(s) now, and moving "
                        f"{now_rows} would leave it at {live + now_rows} against its "
                        f"cap of {self.max_rows}: full, so the application's next "
                        f"event would be refused; nothing was moved. Let the live "
                        f"backlog drain first (`foxy spool drain`), or raise "
                        f"spool_max_rows (FOXY_SPOOL_MAX_ROWS), in the application "
                        f"too: its own enqueue checks its own cap")
            plaintext = int(conn.execute(
                "SELECT COUNT(*) FROM spool_events WHERE key_ref = ? AND api_key != ''",
                (from_ref,)).fetchone()[0])
            moved = conn.execute(
                "UPDATE spool_events SET key_ref = ?, endpoint = ?, api_key = '', "
                "next_attempt_at = 0, leased_until = 0, leased_by = '' "
                "WHERE key_ref = ?", (to_ref, to_endpoint, from_ref)).rowcount
            # 🔴 iris-b1b rework 4 · F5 · A BLANKED KEY IS A DEBT, WHATEVER THE
            # PAIRS. The UPDATE blanks every moved row's key, and the generation
            # was bumped only for a move between two pairs — but since G1 the CLI
            # blanks nothing, so legacy rows under the configured key still hold
            # it when an operator rekeys that key onto itself. At d516012 that
            # move blanked 40 keys, recorded no debt, the CLI's compaction said
            # "clean", and it printed "the old key is not left in freed space"
            # over 29 copies of it. A move between two pairs still bumps as it
            # did: it rewrites every row's endpoint too, which can carry
            # credentials (rework 3 · W7).
            if plaintext or (moved and from_ref != to_ref):
                conn.execute(_BUMP_SCRUB_GENERATION)
        return moved

    def receipt(self, event_id: str) -> dict[str, Any] | None:
        with self._connection() as conn:
            row = conn.execute(
                "SELECT receipt FROM spool_receipts WHERE event_id = ?", (event_id,)
            ).fetchone()
            return json.loads(row["receipt"]) if row else None


def open_spool(path: str | None = None) -> EventSpool:
    return EventSpool(path)
